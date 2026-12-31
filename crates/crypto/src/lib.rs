//! Cryptography tools for CTF challenges. Not for protecting real data.
#![deny(missing_docs)]

use forge_core::Tool;

mod aes_tool;
mod classic;
mod hash;
mod rsa;
mod score;
mod substitution;
mod xor;

/// Every tool in this module.
pub fn tools() -> &'static [&'static dyn Tool] {
    &[
        &classic::Caesar, &classic::Rot47, &classic::Atbash, &classic::Vigenere, &classic::Affine,
        &classic::RailFence, &classic::Columnar, &classic::Bacon, &classic::Polybius,
        &substitution::Frequency, &substitution::Substitute, &substitution::Solve,
        &xor::Xor, &xor::Single, &xor::Repeating, &xor::Known,
        &aes_tool::AesDecrypt, &rsa::Rsa,
        &hash::Hashes, &hash::Identify, &hash::Crack,
    ]
}
