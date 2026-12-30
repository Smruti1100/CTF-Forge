# CTF Forge v0.1

Runs in your browser (Rust/WASM). The server only serves files over HTTPS.
Replace 192.168.1.50 below with your Hosting machine's IP. Give the laptop a fixed
IP (DHCP reservation on your router), because the certificate is tied to it.

## 1. Ubuntu Server (Hosting Machine)

    sudo apt update && sudo apt install -y build-essential curl unzip
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
    . "$HOME/.cargo/env"
    unzip ctf-forge-v0.1.zip && cd ctf-forge
    cargo build --release -p ctf-forge-server

The WASM engine is already built in web/pkg. Install:

    sudo mkdir -p /opt/ctf-forge
    sudo cp target/release/ctf-forge-server /opt/ctf-forge/
    sudo cp -r web /opt/ctf-forge/
    sudo FORGE_CERTS=/opt/ctf-forge/certs /opt/ctf-forge/ctf-forge-server gen-cert 192.168.1.50
    sudo cp deploy/ctf-forge.service /etc/systemd/system/
    sudo systemctl daemon-reload && sudo systemctl enable --now ctf-forge
    sudo ufw allow 8443/tcp      # only matters if ufw is enabled

## 2. Main PC/Laptop

Copy the certificate (ca.pem only, never server.key), then trust it. In PowerShell:

    scp youruser@192.168.1.50:/opt/ctf-forge/certs/ca.pem .
    certutil -user -addstore Root ca.pem

Restart the browser and open https://192.168.1.50:8443

The CA is limited to your server's address and its private key is never saved.
The certificate lasts 820 days; to renew, delete the certs folder, run
gen-cert again and re-import ca.pem.

## Development

After changing Rust code in crates/core or crates/wasm:

    rustup target add wasm32-unknown-unknown
    cargo install wasm-pack --locked
    cargo test -p forge-core
    ./build.sh

Then copy the binary and web/ to /opt/ctf-forge again, bump CACHE in web/sw.js
and run `sudo systemctl restart ctf-forge`.

## Adding a tool

1. Create crates/core/src/tools/my_tool.rs implementing `Tool`.
2. Add it to tools/mod.rs and to `registry()` in lib.rs.
The dropdown in the UI picks it up automatically.
