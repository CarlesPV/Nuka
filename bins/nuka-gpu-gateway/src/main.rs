#![deny(unsafe_code)]

//! GPU gateway (`prod-worker-gpu`, WireGuard + TLS 1.3 mTLS `:8444`).
//! Zero `bip39`, zero `ort`.

fn main() {
    println!("nuka-gpu-gateway v{} scaffold", env!("CARGO_PKG_VERSION"));
}
