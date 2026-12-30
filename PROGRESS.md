# Progress

## Done: v0.1
- Axum HTTPS server, certificate generator, systemd unit
- Dashboard, Web Worker + WASM, offline cache
- Common tool format (bytes in, report + bytes out), output can feed the next tool
- Tools: File info (streams any size), Base64 decode
- Tested: 4 core tests; Chromium over HTTPS on Linux

## Not yet tested
- Real HCL laptop, the systemd unit, Windows certificate import

## Known limits
- Tools other than File info take at most 64 MiB
- Text preview shows the first 64 KiB
- No tool options in the UI yet (the core accepts parameters)
- No cancel button for long runs

## Next: v0.2
Hex view, more magic bytes, strings, flag search (custom flag format)

## Planned additions
RSA and AES, recursive decode/extraction, XOR known plaintext, custom flag
format, PCAP file export, USB keyboard decode, ZIP cracking, writeup export
