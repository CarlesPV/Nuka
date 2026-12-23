# Voice STT/TTS Pipeline (Nuka v5.4.0)

Source of truth: `docs/03_Documento_de_Arquitectura.md` sections 2.1, 4.1, 4.2, and `docs/04_Ingenieria_Seguridad_y_QA.md` section 3.

## 1. End-to-End Flow

1. **Client Capture (Flutter):** PCM 16 kHz / Opus on PTT (or F3 Wyoming satellite), `Silero VAD` FFI (`MIT`, 16 KB ELF aligned under NDK r28+), streamed over WSS (`<= 64 KiB` binary frame) with backpressure and barge-in `< 250 ms`. Mascot -> `listening (1)`.
2. **STT Subprocess (`whisper.cpp`):** Always external sandboxed subprocess (`stdio`/pipe, 0 sockets, never FFI inside `nuka-server`), with `verify_models_lock.py` SHA-256 + GGML `.bin` magic-header check.
   - **Interactive PTT:** `whisper-small` (`MIT`, `q5_0`/`q8_0`) on **CPU** (RTF `~0.15-0.25x` on 8C Zen3/Zen4, residual `<= 400-500 ms` post-PTT, 0 VRAM swaps, **WER `<= 12%` ES/EN**). Future streaming CPU option: `Moonshine` (`MIT`).
   - **Anti-hallucination silence filter:** Reject segments with RMS energy / VAD probability below threshold, anomalous compression ratio, or known Whisper silence cliches.
   - **Batch meetings (F2):** `whisper-large-v3-turbo` (`MIT`, `q5_0`, 30 s mel window, ~0.9x RTF on 8C CPU). **Strictly CPU on 8 GB personal F2/F3** (`~1.4-2.0 GB` RAM, mutually exclusive with OCR); **GPU STT only on B2B `prod-worker-gpu >= 16-24 GB` VRAM** via `POST /internal/v1/stt/transcribe` (`:8444`).
   - **Rejected:** `nvidia/parakeet-tdt-0.6b-v3` (`CC-BY-4.0`, non-streaming).
3. **Decode & Resampling (100% Rust):** Streaming decode via **`symphonia =0.6.1`** (`MPL-2.0`, `default-features = false`, 13 pinned crates in `NOTICE`) + **`rubato`** (`MIT/Apache-2.0`). Raw PCM passed in-memory over pipe (0 plaintext temp files in `/tmp`).
4. **TTFA `p95` Budgets:**
   - `dev-win-rtx3060ti`: `<= 2.8 s` no-RAG / `<= 3.8 s` RAG / `<= 6.0 s` cold / `<= 8.5 s` HEAVY.
   - `dev-laptop-8845hs`: `<= 4.0 s` no-RAG / `<= 5.4 s` RAG / `<= 8.0 s` cold.
   - `prod-hub-linux` CPU: `<= 5.5 s`.
5. **Normalization & Easter Egg:** Exact `"Hola, Shiny"` / `"Hola Shiny"` (case-insensitive, tolerates leading/trailing punctuation) triggers `trigger_shiny` only on direct human text/PTT post-Barrier 1 (never on `TERCEROS` or LLM output).

## 2. `bins/nuka-tts-worker` (Dedicated Rust Binary Crate)

- **Isolation:** Dedicated crate so **neither `nuka-server`, `nuka-adapters-ai`, nor `nuka-gpu-gateway` links `onnxruntime`** (`nuka-server <= 192 MiB RSS` idle, `0 bytes ort`).
- **ONNX Runtime:** Sole crate linking **`ort = "=2.0.0-rc.15"` (`default-features = false, features = ["std", "ndarray", "load-dynamic"]`)** -> mandatory migration to `ort 2.0.0` GA before F4.0 CRA CE (Plan B: Python `onnxruntime` worker behind the same `TtsProvider` UDS trait if `ort` misses GA).
- **Dependencies:** `0 reqwest` (verified with `cargo tree --manifest-path bins/nuka-tts-worker/Cargo.toml`), `rubato`, and `nuka-infra-common` (`feature = "c2pa"` enabled in F4.0 only, `rust_native_crypto`, `0 openssl`, no `file_io`).
- **Runtime:** UDS `nuka-tts.sock`, token via `stdin`/pipe/`0600` file (`0 env`), kernel no-network sandbox (`bwrap`+AppArmor+`seccomp`+cgroup v2 `MemoryMax=1.5G`/`TasksMax=32`), **idle TTL `5 min`**, `~0.6-1.2 GB` RAM when warm.

## 3. Symmetric ES/EN Synthesis (Zero `espeak-ng`)

- **Model:** **`kokoro-v1.0.onnx`** (`Apache-2.0`, 24 kHz) + **`voices-v1.0.bin`** (SHA-256 + magic-header checked). Eliminates `kokoro-onnx`, `espeakng-loader`, `phonemizer`, and `espeak-ng`.
- **English G2P:** **`CMUdict`** (`BSD-2-Clause`) + deterministic phonetic fallback rules for OOV/proper nouns.
- **Spanish G2P:** Custom deterministic IPA module (`MIT/Apache-2.0`): base functional in F1C-core; full normalizer (numbers, dates, acronyms, homographs) validated against Kokoro `config.json` on `evals/datasets/g2p_es_golden.jsonl` (`>= 150` phrases) targeting **`PER <= 2%` (`>= 98%` phonemic accuracy)** in F1D-hardening.

## 4. `LanguagePack` ISO 639-1 & Best-Effort Safety

- Core uses `nuka-domain::LanguageCode` (ISO 639-1), parameterizes `SttProvider`/`TtsProvider`/`PiiScrubber`, Flutter `.arb` l10n, and `GET /api/v1/capabilities` (`supported_languages`).
- Languages outside `enabled_languages` or `'und'` run in local *best-effort* mode (no WER SLA, no native TTS unless optional local BYO-TTS) and **fail-closed block `tier:cloud_byo`** whenever `pii_ner_verified = false` or `'und'`.

## 5. Wake-Word (F3) & EU AI Act Art. 50(2) Watermarking (F4.0)

- **F3 Wake-Word:** **`microWakeWord`** (`Apache-2.0`, native ESPHome / ESP32-S3 Wyoming LAN `TCP :10200/:10300`, 100% offline). Target: `<= 0.5` FA/24 h, `>= 95%` TPR on `>= 48-100 h` acoustic corpus (`SNR >= 15 dB`, 1-2 m). Never `openWakeWord` (`CC-BY-NC-SA`).
- **F4.0 Double-Layer Marking (Art. 50(2)):**
  - **Audio Watermark:** **`Meta AudioSeal`** (`MIT`, ONNX opset 17 inside `ort`, budget `<= 80 ms`/segment, `<= 120 MiB` extra RAM). Pipeline in Rust: downsample 24 -> 16 kHz (`rubato`), **zero-pad to exact multiple of `320` samples (`T % 320 == 0`, 20 ms grid at 16 kHz)**, preserve continuous overlap-add filter state across chunks, run residual delta inference, trim, upsample 16 -> 24 kHz (`rubato`), compensate round-trip group delay/phase before summing onto Kokoro 24 kHz audio. Gate 4 target: **`>= 99%` detection** (incl. clips `< 1 s`).
  - **Provenance Metadata:** **`c2pa`** (`rust_native_crypto`, in-memory stream, 0 disk temp files) on synthetic audio (`bins/nuka-tts-worker`) and AI-exported docs/minutes (`JSON-LD` / detached C2PA manifest in `nuka-server`). Production GA uses C2PA Trust List CA (~USD 289-600/yr + TSA RFC 3161) vs dev PKI.
