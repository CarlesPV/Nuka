#![deny(unsafe_code)]

//! Isolated offline TTS worker (`kokoro-v1.0.onnx` + F4.0 `AudioSeal` over UDS).
//! ONLY crate allowed to link `ort`/`ort-sys`.
//! Zero `reqwest`, zero `bip39`.

fn main() {
    println!("nuka-tts-worker v{} scaffold", env!("CARGO_PKG_VERSION"));
}
