# CTF Forge v0.3

Runs in your browser (Rust/WASM). The server only serves files over HTTPS.
Replace 192.168.1.50 below with your HCL laptop's IP. Give the laptop a fixed
IP (DHCP reservation on your router), because the certificate is tied to it.

## 1. HCL laptop (Ubuntu Server)

    sudo apt update && sudo apt install -y build-essential curl unzip
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
    . "$HOME/.cargo/env"
    unzip ctf-forge-v0.3.zip && cd ctf-forge
    cargo build --release -p ctf-forge-server

The WASM engine is already built in web/pkg. Install:

    sudo mkdir -p /opt/ctf-forge
    sudo cp target/release/ctf-forge-server /opt/ctf-forge/
    sudo cp -r web /opt/ctf-forge/
    sudo FORGE_CERTS=/opt/ctf-forge/certs /opt/ctf-forge/ctf-forge-server gen-cert 192.168.1.50
    sudo cp deploy/ctf-forge.service /etc/systemd/system/
    sudo systemctl daemon-reload && sudo systemctl enable --now ctf-forge
    sudo ufw allow 8443/tcp      # only matters if ufw is enabled

## 2. HP OMEN (Windows)

Copy the certificate (ca.pem only, never server.key), then trust it. In PowerShell:

    scp youruser@192.168.1.50:/opt/ctf-forge/certs/ca.pem .
    certutil -user -addstore Root ca.pem

Restart the browser and open https://192.168.1.50:8443

The CA is limited to your server's address and its private key is never saved.
The certificate lasts 820 days; to renew, delete the certs folder, run
gen-cert again and re-import ca.pem.

## Run on one Windows laptop (no server)
Needs Python. In the ctf-forge folder:

    py -m http.server 8000 --bind 127.0.0.1 --directory web

Open http://localhost:8000 (press Ctrl+F5 after upgrading).

## Layout
- crates/core: shared Tool/Session contract
- crates/forensics, crates/encoding, crates/crypto: module crates
- crates/wasm: integration; its registry() lists the modules
- crates/server: HTTPS static server
- web: interface only

## Development
    rustup target add wasm32-unknown-unknown
    cargo install wasm-pack --locked
    cargo test
    ./build.sh

Then copy the binary and web/ to /opt/ctf-forge, bump CACHE in web/sw.js and
run `sudo systemctl restart ctf-forge`.

## Adding a tool
Implement `Tool` and `Session` in a module crate and add it to that crate's
`tools()`. For a new module crate, also add it to the workspace members and to
`modules()` in crates/wasm/src/lib.rs. The UI builds itself from that list.

## Notes
- The crypto tools are for CTF challenges, not for protecting real data.
- The substitution solver's letter statistics come from the Python documentation (PSF licence).
