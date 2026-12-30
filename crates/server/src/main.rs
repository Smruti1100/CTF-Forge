//! Static HTTPS file server. It has no upload route and does no CTF work.
mod certs;

use std::{net::SocketAddr, path::PathBuf};

use axum::{
    http::{header, HeaderName, HeaderValue},
    Router,
};
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer};

const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
    object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn app(web: PathBuf) -> Router {
    let set = |name: HeaderName, value: &'static str| {
        SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(value))
    };
    Router::new()
        .fallback_service(ServeDir::new(web))
        .layer(set(header::CONTENT_SECURITY_POLICY, CSP))
        .layer(set(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(set(header::REFERRER_POLICY, "no-referrer"))
        .layer(set(header::CACHE_CONTROL, "no-cache"))
}

fn var(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cert_dir = PathBuf::from(var("FORGE_CERTS", "certs"));
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("gen-cert") {
        return certs::generate(&cert_dir, &args[1..]);
    }

    let web = PathBuf::from(var("FORGE_WEB", "web"));
    if !web.join("pkg/forge_wasm_bg.wasm").exists() {
        return Err(format!("WASM build not found in {}. Run ./build.sh first.", web.display()).into());
    }
    let addr: SocketAddr = var("FORGE_ADDR", "0.0.0.0:8443").parse()?;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
        cert_dir.join("server.pem"),
        cert_dir.join("server.key"),
    )
    .await
    .map_err(|e| format!("Cannot load certificate ({e}). Run: ctf-forge-server gen-cert <server-ip>"))?;

    println!("CTF Forge on https://{addr}");
    axum_server::bind_rustls(addr, tls)
        .serve(app(web).into_make_service())
        .await?;
    Ok(())
}
