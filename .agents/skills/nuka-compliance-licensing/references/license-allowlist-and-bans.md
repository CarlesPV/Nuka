# License Allowlist, MPL-2.0 §3.2, Bans, and SBOM Scope (Nuka v5.4.0)

Source of truth: `LICENSE`, `COMMERCIAL_LICENSE.md`, `NOTICE`, `CONTRIBUTING.md`, `docs/04_Ingenieria_Seguridad_y_QA.md` sections 5.1-5.3, and `RNF-15`.

## 1. Nuka First-Party Licensing & IP Policy

- **License (code & technical docs):** `PolyForm Noncommercial License 1.0.0` (source-available public repo).
- **Required Notice:** `Copyright 2026 Carles Peiró (@CarlesPV)`
- **Pre-Commercial Status (F0-F3):** Zero commercial offering, zero paid support/hosting/subscriptions, zero commercial binaries, zero monetization (direct or indirect). Out of scope of CRA commercial manufacturer duties until F4.0.
- **Commercial License (F4.0 B2B):** Separate commercial license required for any business/for-profit use (`COMMERCIAL_LICENSE.md`, `sku-b2b-f40` single-tenant on-premise per SME).
- **Brand & Mascot Exclusion (All Rights Reserved):** The name "Nuka", logos, icons, wordmarks, visual system, mockups, and mascot artwork under `assets/branding_v3/`, `design/`, and `nuka_mascot_*` are **All Rights Reserved** and explicitly excluded from `PolyForm Noncommercial 1.0.0`. Fonts `Plus Jakarta Sans` and `JetBrains Mono` keep `OFL-1.1`.
- **External Contributions (`CONTRIBUTING.md`):** Pull Requests (code and docs) are **CLOSED** to preserve 100% single-author clean IP chain (no CLA overhead). External Issues and private Security Advisories are welcome.

## 2. Automatic Permissive Dependency Allowlist

Accepted in `deny.toml` and `verify_py_licenses.py`:
- `MIT`, `MIT-0`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`
- `BSD-2-Clause`, `BSD-3-Clause`, `0BSD`, `ISC`, `Zlib`
- `Unicode-3.0`, `Unicode-DFS-2016`, `CDLA-Permissive-2.0`, `CC0-1.0`, `BSL-1.0`, `OpenSSL`
- Python normalized SPDX extras: `PSF-2.0`, `HPND` / `MIT-CMU`, `Unlicense`
- Explicit dual choice: `ntfy` under `Apache-2.0` (not `GPL-2.0`); `pypdfium2` under `Apache-2.0 OR BSD-3-Clause`; `ort` (`MIT OR Apache-2.0`, must migrate `=2.0.0-rc.15` -> `2.0.0 GA` pre-F4.0 CRA CE).

## 3. Exact `MPL-2.0 §3.2` Nominal Allowlist (Source Offer in `NOTICE`)

NO other `MPL-2.0` crate or package is permitted.

### Rust (13 crates, pinned `=0.6.1`, `default-features = false`)
1. `symphonia`
2. `symphonia-core`
3. `symphonia-bundle-mp3`
4. `symphonia-bundle-flac`
5. `symphonia-codec-aac`
6. `symphonia-codec-pcm`
7. `symphonia-codec-vorbis`
8. `symphonia-format-isomp4`
9. `symphonia-format-mkv`
10. `symphonia-format-ogg`
11. `symphonia-format-riff`
12. `symphonia-metadata`
13. `symphonia-common`

### Python (3 runtime clean venvs, locked in `uv.lock`)
1. `certifi` (`MPL-2.0`)
2. `tqdm` (`MPL-2.0 AND MIT` - compound SPDX parsing required)
3. `pathspec` (`MPL-2.0`)

*Compliance duty:* Each F4.0+ commercial release must ship/offer the corresponding upstream source for all MPL-2.0 covered files per `MPL-2.0 §3.2`.

## 4. Complete Banned List (Zero Tolerance in Distributable Product)

- **Banned License Families:** `AGPL` (e.g., `PyMuPDF`, packaged `SearXNG`), `GPL-2.0`/`GPL-3.0` (e.g., `espeak-ng`, `kokoro-onnx`/`espeakng-loader`, `phonemizer`, `Piper`, `torchcodec`/FFmpeg GPL), static `LGPL` (e.g., `EasyOCR`/`python-bidi`, `soundfile`/`libsndfile`), `CC-BY-SA`, `CC-BY` / `CC-BY-4.0` (e.g., `nvidia/parakeet-tdt-0.6b-v3`), `CC-BY-NC-*` (e.g., `GLiNER` v1, pretrained `openWakeWord`), `MPL-2.0` outside Section 3 allowlist, `SSPL`, `EPL`, `EUPL`, `CPL`, `BUSL`, `Proprietary`, `UNKNOWN`.
- **Banned Rust Crates:** `aws-lc-sys`, `aws-lc-fips-sys`, `aws-lc-rs`.
- **Banned Python Modules / Native Libs:** `torch`, `torchvision`, `torchaudio`, `torchcodec`, `av`, `chardet`, `soundfile`, `libsndfile`, `sndfile`, `pymupdf`, `easyocr`, `python-bidi`, `kokoro-onnx`, `espeakng-loader`, `espeak-ng`, `espeak`, `phonemizer`, `openwakeword`, `opencv-python`, `opencv-python-headless`, `scipy` (LGPL `libquadmath`), `pillow==13.0.0` (`CVE-2026-137940`), `avcodec`, `libavformat`, `libavutil`, `libswscale`, `libswresample`, `libavfilter`, `libavdevice`, `libx264`, `libx265`, `ffmpeg`.
- **Banned Serialized Artifacts:** `.pkl`, `.pt`, `.ckpt`, `.joblib`, `.h5`, `.hdf5`, `.keras`, `.dill`, `.cloudpickle`, `.mar`, `.npy`/`.npz` with `dtype=object` (numeric-only `\x93NUMPY` allowed), and `.pth`/`.bin` containing pickle streams (`pickletools.genops()` protocols 0-5), ZIP `data.pkl`, or HDF5 magic (`\x89HDF\r\n\x1a\n`).

## 5. External BYO & Dev-Only Exclusions (OUT of Commercial SBOM)

| Component | License | Role & Why Excluded |
|---|---|---|
| `SearXNG` | `AGPL-3.0` | Strictly external BYO container operated by user on `127.0.0.1:8888` (`loopback_searxng`); never linked, modified, or packaged. |
| `Valkey` | `BSD-3-Clause` | External BYO cache paired with `SearXNG` on `internal: true` Docker network (with ACL). |
| `evals/` (`Promptfoo`, `Garak`, `PyRIT`, `DeepEval`) | `MIT` / `Apache-2.0` | Dev/QA only (`evals/.venv` and `evals/package-lock.json`); audited via `npm audit`/`osv-scanner`. |
| `tools/` (`ruff`, `mypy`, `bandit`, `pip-audit`, `pip-licenses`, `syft`) | Permissive | Dev/CI only (`tools/.venv`). |
| `Mozilla Common Voice`, `Meta VoxPopuli` (ES/EN) | `CC0-1.0` | Evaluation datasets only; never shipped inside product binary. |

## 6. Commercial SBOM & Supply-Chain Commands

- **Cargo:** `[registry] global-min-publish-age = "7 days"`; `cargo deny --manifest-path <path> [--no-default-features --features <...>] check` (`>= 0.22.3`, targets `x86_64-unknown-linux-gnu` + `aarch64-linux-android` without `windows-msvc`, `unsound = "all"`).
- **CycloneDX SBOM (`ci-nightly`):**
  - `cargo cyclonedx --manifest-path core/nuka-server/Cargo.toml --no-default-features --features sku-b2b-f40 --format json`
  - `uv export --frozen --no-dev --format cyclonedx1.5` / `syft file:workers/<w>/uv.lock -o cyclonedx-json` (for the 3 runtime workers)
  - `syft file:client_flutter/pubspec.lock -o cyclonedx-json`
- **Scoped Rust `deny.toml` `[licenses].exceptions` Allowlist:** Only the 13 `symphonia-*@0.6.1` (`MPL-2.0`) crates (incl. `symphonia-common`) plus `sqlcipher-src@421.0.0`/`422.0.0` (`["blessing", "WTFPL"]`, `libtomcrypt` unused under `vendored-openssl`).
- **F4.0 Pre-GA Notes:** Include `NVIDIA CUDA EULA` notice for B2B GPU binaries; re-verify `sherpa-onnx` mirror terms and `'espeak'` strings discovered in `sherpa-onnx==2.0.4` `.so` during Spike (F2 gate); ensure `sqlite-vec 0.1.9` stable + `ort 2.0.0 GA` (`blk-780323`) + `SQLCipher 4.22.0` stable / `SQLite >= 3.55.0` (`blk-89a688`, no `5.0.0-rc.1`).
