# Python `uv` Worker Isolation (Nuka v5.4.0)

Source of truth: `docs/03_Documento_de_Arquitectura.md` sections 2.1, 4.2, 4.3 and `docs/04_Ingenieria_Seguridad_y_QA.md` section 5.3.

## 1. Three Separate Environment Groups

1. **`tools/.venv`:** Lint/SAST/license/SBOM tooling (`ruff`, `mypy`, `bandit`, `pip-audit`, `pip-licenses`, `syft`). Excluded from commercial SBOM.
2. **`evals/.venv`:** Red-team/QA (`promptfoo 0.128.0` on `Node.js 26 LTS`, `garak 0.18.0`, `pyrit 1.1.0`, `deepeval 4.3.7`). Excluded from commercial SBOM.
3. **3 Runtime Worker `.venv`s (`workers/<w>/.venv`):** Managed with **`uv 0.14.0`** on **`Python 3.14.x`** (`>=3.13,<3.15`; avoid `Python 3.15` until stable `onnxruntime` wheels exist). CPU-only wheels (`onnxruntime`), 0 dev/eval tools, reproducible via `pyproject.toml` + `uv.lock` (multi-platform SHA-256 hashes) + `uv sync --locked --no-dev`. Only these 3 (plus `Cargo.lock` and `client_flutter/pubspec.lock`) enter the commercial SBOM (`syft` / `uv export --frozen --format cyclonedx1.5`).

## 2. The Three Isolated Runtime Workers

| Worker | Deployment | Transport / IPC | cgroup v2 Budget | Models & Constraints |
|---|---|---|---|---|
| `workers/rag_ner_worker_py` | `dev-*` and `prod-hub-linux` | UDS `nuka-rag-ner.sock` | `MemoryMax=4.5G`, `TasksMax=64` | Lazy-load CPU ONNX (`~2.4-4.1 GB` peak): `Qwen3-Embedding-0.6B` ONNX INT8 (MRL `768d` + L2 renorm + `vec_int8()`, `~1.0-1.5 GB`), `BAAI/bge-reranker-v2-m3` ONNX INT8 (RRF `k = 60`, `top_30` vec + `top_30` FTS5 -> `top_16` -> gating -> reranker, `~0.9-1.4 GB`), F2 `fastino/gliner2-privacy-filter-PII-multi` ES/EN (`~0.5-1.2 GB`, exported offline to ONNX and executed via pure `onnxruntime`, `0 torch`, never runtime PyTorch `gliner2`). |
| `workers/doc_ingest_worker_py` | `dev-*` and `prod-worker-gpu` (**0 on `prod-hub-linux`**) | UDS `nuka-doc-ingest.sock` | `MemoryMax=4G`, `TasksMax=64` | **Clean fallback base activated (Day-1 Spike):** `pypdfium2`, `onnxruntime`, `charset-normalizer`, `numpy`, `pyclipper`, `pydantic`, `shapely` (`0 torch`, `0 CVEs`, `0 LGPL`, `0 FFmpeg`). `docling-slim` extras excluded (`opencv-python*` FFmpeg, `scipy` LGPL `libquadmath`, `pillow==13.0.0` `CVE-2026-137940`). **`max_tasks_per_child = 1`** in B2B. Runs on bounded `tmpfs` (`size=4G,noexec,nosuid,nodev`; max 1 job dev / 2 B2B, cap `<= 500 MB`/file) + ephemeral `/dev/urandom` swap. |
| `workers/media_batch_worker_py` | Ephemeral per job (`dev-*`, Hub CPU fallback, or `prod-worker-gpu :8444` with `diarize = true`) | Ephemeral `stdio`/pipe (terminates via `exit()`) | `MemoryMax=2.5G`, `TasksMax=32` | **Default OFF (`tenants.diarization_enabled = 0`)** until DPIA Art. 9 clears biometrics. CPU-only `sherpa-onnx` (`Apache-2.0`; Spike note: `sherpa-onnx==2.0.4` `.so` contains `'espeak'` strings -> pending F2 symbol/license audit) + `pyannote-segmentation-3.0` ONNX (`MIT`) + `3dspeaker_speech_eres2net` ONNX (`Apache-2.0`). Zero persisted embeddings; zero buffers with `ndarray.fill(0)` / `ctypes.memset` then `exit()`. |

## 3. IPC & Kernel Sandbox Rules (F1B+)

- **Token delivery:** Ephemeral CSPRNG session token passed strictly via protected file (`0600`), pipe, or `stdin`. Never `argv` or `env`. Verify in constant time (`subtle` on Rust side). Propagate `X-Trace-Id`.
- **No-network kernel isolation:** `bwrap --unshare-all --unshare-net --die-with-parent --new-session --clearenv --cap-drop ALL` (AppArmor `/etc/apparmor.d/bwrap-userns-restrict` preserving `kernel.apparmor_restrict_unprivileged_userns = 1`) + `seccomp` blocking `socket`/`connect`/`io_uring_setup`/`ptrace`/`bpf`/`userfaultfd` + `LimitMEMLOCK=64M`, `RLIMIT_CORE=0`, `PYTHONDONTWRITEBYTECODE=1`, `HF_HUB_OFFLINE=1`.
- **Schema parity:** DTOs derived from OpenAPI 3.1 (`utoipa 6.0.0`/`schemars 1.2`), checked against Pydantic and Dart in Gate 3.
- **Banned Python modules (additions from Day-1 Spike):** also ban `opencv-python`, `opencv-python-headless`, `scipy`, and `pillow==13.0.0`.

## 4. License Hygiene & `pickletools.genops()` 0-5 Rule

- **Allowed `MPL-2.0 §3.2` exact Python allowlist (must appear in `NOTICE`):** `certifi` (`MPL-2.0`), `tqdm` (`MPL-2.0 AND MIT`), `pathspec` (`MPL-2.0`).
- **Extra normalized SPDX allowed:** `PSF-2.0`, `HPND`, `MIT-CMU`, `Unlicense`.
- **Banned Python modules:** `torchcodec`, `chardet`, `soundfile`, `torch`, `kokoro-onnx`, `espeakng-loader`, `easyocr`, `python-bidi`, `pymupdf`, `espeak-ng`, `phonemizer`, `openwakeword`, `av`, `torchvision`, `torchaudio`.
- **Banned native symbols in `.so`/`.dll`:** `espeak`, `avcodec`, `libavformat`, `libavutil`, `libswscale`, `libswresample`, `libavfilter`, `libavdevice`, `libx264`, `libx265`, `ffmpeg`, `libsndfile`, `sndfile`.
- **Banned extensions:** `.pkl`, `.pt`, `.ckpt`, `.joblib`, `.h5`, `.hdf5`, `.keras`, `.dill`, `.cloudpickle`, `.mar`.
- **`.npy` / `.npz`:** Validate `\x93NUMPY` header; allow numeric dtypes only; block `dtype=object`.
- **`.pth` / `.bin`:** Structural inspection via `pickletools.genops()` covering **protocols 0-5** (do not rely only on `0x80`), ZIP member scan (`data.pkl`), and HDF5 magic (`\x89HDF\r\n\x1a\n`).
- **Pipeline:** `just ci-pre-push` runs `pip-audit --strict`, `pip-licenses`, and `verify_py_licenses.py`; multi-GB `verify_models_lock.py` runs in `just ci-nightly` to keep pre-push `< 2-3 min`.
- **External ONNX conversion (0 `torch` locally):** If an upstream model requires PyTorch-to-ONNX conversion externally (e.g., Google Colab per `docs/guides/google_ai_pro_workflow.md`), download ONLY `.onnx`, JSON config/tokenizer, and `manifest.json` into `models/` (never `.pt`/`.pth`/`.ckpt`/`.pkl`), validate via `verify_py_licenses.py` + SHA-256 in `models.lock.json`, and archive the stripped `.ipynb` export recipe for CRA Art. 13.13 traceability.
