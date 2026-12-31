//! Textbook RSA attacks on values pasted as `n = …` lines.
use std::collections::BTreeMap;

use forge_core::{buffered, Field, Output, Params, Session, Tool, ToolInfo};
use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_traits::{One, Zero};

const MAX_BITS: u64 = 8192;

/// Recovers an RSA plaintext.
pub struct Rsa;

impl Tool for Rsa {
    fn info(&self) -> ToolInfo {
        ToolInfo {
            id: "rsa", name: "RSA attacks",
            description: "Lines n=, e=, c= (plus d=, p=, q=, or e2=, c2=). Tries known factors, small e, common modulus, Fermat, Wiener",
            params: &[],
        }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(buffered(|input| {
            if input.is_empty() {
                return Ok(Output { data: Some(Vec::new()), ..Output::default() });
            }
            let v = parse(&String::from_utf8_lossy(&input))?;
            let (method, m) = solve(&v)?;
            Ok(Output {
                report: vec![Field::new("Method", method), Field::new("m (decimal)", m.to_string())],
                data: Some(m.to_bytes_be()),
                text: None,
            })
        }))
    }
}

type Values = BTreeMap<String, BigUint>;

fn parse(text: &str) -> Result<Values, String> {
    let mut values = Values::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once(['=', ':']) else { continue };
        let value = value.trim().trim_end_matches(['L', ',']);
        let number = match value.strip_prefix("0x") {
            Some(h) => BigUint::parse_bytes(h.as_bytes(), 16),
            None => BigUint::parse_bytes(value.as_bytes(), 10),
        }.ok_or(format!("Could not read the number for '{}'", name.trim()))?;
        if number.bits() > MAX_BITS {
            return Err("Numbers are limited to 8192 bits".into());
        }
        values.insert(name.trim().to_lowercase(), number);
    }
    Ok(values)
}

fn solve(v: &Values) -> Result<(&'static str, BigUint), String> {
    let n = v.get("n").filter(|n| **n > BigUint::one()).ok_or("Missing n")?;
    let c = v.get("c").ok_or("Missing c")?;
    let e = v.get("e").cloned().unwrap_or_else(|| BigUint::from(65537u32));
    if let Some(d) = v.get("d") {
        return Ok(("given d", c.modpow(d, n)));
    }
    let from_factor = |p: &BigUint| -> Result<BigUint, String> {
        let q = n / p;
        if p * &q != *n || p.is_one() || q.is_one() {
            return Err("p or q is not a factor of n".into());
        }
        let phi = if *p == q { p * (p - 1u32) } else { (p - 1u32) * (q - 1u32) };
        let d = e.modinv(&phi).ok_or("e has no inverse for these factors")?;
        Ok(c.modpow(&d, n))
    };
    if let Some(p) = v.get("p").or_else(|| v.get("q")) {
        if p.is_zero() {
            return Err("p cannot be zero".into());
        }
        return Ok(("given factor", from_factor(p)?));
    }
    if let (Some(e2), Some(c2)) = (v.get("e2"), v.get("c2")) {
        return Ok(("common modulus", common_modulus(n, &e, c, e2, c2)?));
    }
    if let Some(small) = u32::try_from(&e).ok().filter(|&e| (2..=17).contains(&e)) {
        // m^e = c + k*n for a small k.
        let mut value = c.clone();
        for _ in 0..10_000 {
            let root = value.nth_root(small);
            if root.pow(small) == value {
                return Ok(("small e root", root));
            }
            value += n;
        }
    }
    if let Some(p) = fermat(n) {
        return Ok(("Fermat factorisation (close primes)", from_factor(&p)?));
    }
    if let Some(p) = wiener(&e, n) {
        return Ok(("Wiener (small d)", from_factor(&p)?));
    }
    Err("No attack worked. If you can factor n elsewhere, add p=".into())
}

fn fermat(n: &BigUint) -> Option<BigUint> {
    if n.is_even() {
        return Some(BigUint::from(2u32));
    }
    let mut a = n.sqrt();
    if &a * &a < *n {
        a += 1u32;
    }
    for _ in 0..100_000 {
        let square = &a * &a - n;
        let b = square.sqrt();
        if &b * &b == square {
            return Some(&a - &b).filter(|p| !p.is_one());
        }
        a += 1u32;
    }
    None
}

/// Walks the continued fraction of e/n looking for d.
fn wiener(e: &BigUint, n: &BigUint) -> Option<BigUint> {
    let (mut a, mut b) = (e.clone(), n.clone());
    let (mut k0, mut k1) = (BigUint::zero(), BigUint::one());
    let (mut d0, mut d1) = (BigUint::one(), BigUint::zero());
    while !b.is_zero() {
        let (q, r) = a.div_rem(&b);
        (a, b) = (b, r);
        (k0, k1) = (k1.clone(), &q * &k1 + &k0);
        (d0, d1) = (d1.clone(), &q * &d1 + &d0);
        if k1.is_zero() {
            continue;
        }
        let ed = e * &d1;
        if ed.is_zero() || !((&ed - 1u32) % &k1).is_zero() {
            continue;
        }
        let phi = (&ed - 1u32) / &k1;
        if phi >= *n {
            continue;
        }
        let sum = n - &phi + 1u32; // p + q
        let square = &sum * &sum;
        let four = n * 4u32;
        if square < four {
            continue;
        }
        let root = (&square - &four).sqrt();
        let p = (&sum + &root) / 2u32;
        if !p.is_one() && p < *n && (n % &p).is_zero() {
            return Some(p);
        }
    }
    None
}

fn common_modulus(n: &BigUint, e1: &BigUint, c1: &BigUint, e2: &BigUint, c2: &BigUint) -> Result<BigUint, String> {
    let signed = |x: &BigUint| BigInt::from(x.clone());
    let gcd = signed(e1).extended_gcd(&signed(e2));
    if !gcd.gcd.is_one() {
        return Err("e and e2 must be coprime".into());
    }
    let power = |c: &BigUint, x: &BigInt| -> Result<BigUint, String> {
        let base = if x.sign() == num_bigint::Sign::Minus { c.modinv(n).ok_or("c has no inverse mod n")? } else { c.clone() };
        Ok(base.modpow(x.magnitude(), n))
    };
    Ok(power(c1, &gcd.x)? * power(c2, &gcd.y)? % n)
}
