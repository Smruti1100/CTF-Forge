# Progress

## Done: v0.3
- Crates: core, forensics, encoding, crypto
- Forensics: File info, Hex view, Strings, Flag search
- Encoding: Base64 decode, Encode/decode (9 formats), Auto decode, JWT inspect
- Crypto: Caesar, ROT47, Atbash, Vigenere, Affine, Rail fence, Columnar,
  Bacon, Polybius, Frequency, Substitution (manual + solver), XOR (key,
  single-byte, repeating, known plaintext), AES ECB/CBC decrypt, RSA attacks,
  Hashes, Hash identify, Wordlist crack
- Module cards and tool list are built from the engine

## Not yet tested
- Real HCL laptop, systemd unit, Windows

## Known limits
- Most tools: 64 MiB input; XOR analysis: 64 KiB
- Substitution solver needs long English text and may get rare letters wrong
- Auto decode: does not try ciphers or carve files out of images; a layer
  detected wrongly stops the chain
- Vigenere has no automatic key recovery
- Hash crack: unsalted, no mutation rules
- AES: no GCM or CTR

## Rest of Forensics (not built)
Header fixer, hex patcher, trailing data, EXIF, PNG chunks, carving, entropy,
archive and PDF inspection, binary diff, timestamps

## Next
v0.4 Steganography. Later: PCAP export, USB keyboard decode, ZIP cracking,
writeup export
