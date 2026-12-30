# Progress

## Done: v0.2
- Module crates: core (contract only), forensics, encoding
- Streaming interface for all tools; tool options drawn from Rust
- Tools: File info, Hex view (read-only), Strings (UTF-8, UTF-16 LE/BE),
  Flag search, Base64 decode
- Cancel button
- Tested: 6 integration tests; Chromium over HTTPS on Linux

## Not yet tested
- Real HCL laptop, systemd unit, Windows (certificate, Python method)

## Known limits
- Base64 decode: 64 MiB input
- Strings: stops at 4 MiB of output; runs split at 4096 characters
- Flag search: body up to 200 printable ASCII characters, ends at the first },
  stops at 500 matches, does not look inside UTF-16 (run Strings first)
- Preview shows the first 64 KiB
- One WASM file for all modules

## Rest of Forensics (not built)
Header fixer, hex patcher, trailing data, EXIF, PNG chunks, carving, entropy,
archive and PDF inspection, binary diff, timestamps

## Planned additions
RSA and AES, recursive decode/extraction, XOR known plaintext, PCAP file
export, USB keyboard decode, ZIP cracking, writeup export
