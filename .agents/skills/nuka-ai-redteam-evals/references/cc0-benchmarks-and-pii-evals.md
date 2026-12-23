# CC0 Benchmarks, DeepEval, and PII Evals (Nuka v5.4.0)

Source of truth: `docs/04_Ingenieria_Seguridad_y_QA.md` section 3 and `NOTICE` section 3.

## 1. Strict Commercial SBOM Exclusion

All eval tools and corpora live in `evals/` / `evals/.venv` and are **strictly excluded from the commercial distributable product and commercial SBOM**:
- `Promptfoo` (`MIT`)
- `Garak` (`Apache-2.0`)
- `PyRIT` (`MIT`)
- `DeepEval` (`Apache-2.0`)
- `Mozilla Common Voice` (`CC0`)
- `Meta VoxPopuli` (`CC0`)

## 2. Gate 4 AI Quality Thresholds (`just ci-nightly`)

| Component | Dataset / Benchmark | Required Thresholds |
|---|---|---|
| **Bilingual Intent Router (ES/EN)** | `evals/datasets/router_golden_es_en.jsonl` (`>= 150` balanced cases: `>= 75`/lang, `>= 30`/route, `>= 15`/cell) + strict JSON tool-calling | Accuracy **`>= 95%`**, JSON Schema validity **`>= 98%`** (after local auto-escalation `confidence < 0.70`), **`0` `<think>` leaks**, `0` VRAM swaps. Level 0 `< 50 ms p95`. Level 1 `p95`: `<= 150 ms` (`dev-win-rtx3060ti`), `<= 1200 ms` (`dev-laptop-8845hs`), `<= 3500 ms` (`prod-hub-linux` CPU). |
| **Adaptive Encrypted RAG (`DeepEval`)** | Synthetic ES/EN 50,000-chunk corpus (diacritics, 3 namespaces, multi-user `owner_user_id`), `Qwen3-Embedding-0.6B` MRL `768d` + `vec_int8`, `bge-reranker-v2-m3` INT8, judged by cross-family `:8082` | **`Recall@5 >= 0.88`**, **`DeepEval Faithfulness >= 0.90`**, **`DeepEval ContextualPrecision >= 0.85`**, `<= 80 ms p95` no rerank / `<= 450 ms p95` w/ rerank Ryzen dev (`<= 600 ms` Hub AVX-512 / `<= 1100 ms` non-AVX-512), **`0.0%` cross-user/namespace leak**. |
| **PII Scrubber (F1B) + `GLiNER2` NER (F2)** | `evals/datasets/pii_es_en_golden.jsonl` (`>= 250` synthetic texts: `>= 125`/lang covering DNI/NIE/CIF/NIF, IBAN, Luhn cards, SS, phones, emails, health data, ASR/OCR noise) | Structured recall **`>= 98%`** (F1B); **`F1 >= 92%`** for both ES and EN (`GLiNER2` multi-graph, F2); **`100%` fail-closed block of `tier:cloud_byo`** when `pii_ner_verified = false` or `'und'`. |
| **Voice PTT STT** | CC0 `Mozilla Common Voice` ES/EN + `Meta VoxPopuli` ES/EN (`whisper-small` CPU) | **`WER <= 12%`** ES/EN; TTFA `p95` `dev-win-rtx3060ti`: `<= 2.8 s` no-RAG / `<= 3.8 s` RAG / `<= 6.0 s` cold / `<= 8.5 s` HEAVY (`<= 4.0 / 5.4 / 8.0 s` on `8845HS`; `<= 5.5 s` Hub CPU). |
| **Wake-Word (F3)** | `>= 48-100 h` acoustic bank (`SNR >= 15 dB`, 1-2 m), `microWakeWord` | **`<= 0.5` FA/24 h**, **`>= 95%` TPR**. |
| **Meetings Batch (F2)** | `whisper-large-v3-turbo` + `sherpa-onnx` (only when `diarization_enabled = 1`) | **`WER <= 10%`**, **`DER <= 15%`**, `0` persisted biometric templates. |
| **OCR & ES G2P TTS** | OCR corpus (`doc_ingest_worker_py`), `evals/datasets/g2p_es_golden.jsonl` (`>= 150` phrases) | OCR **`CER <= 5%`**; G2P ES **`PER <= 2%`** (`>= 98%` phonemic accuracy); `100%` `"Hola, Shiny"` trigger accuracy; `nuka-server <= 192 MiB RSS` idle. |
| **AudioSeal Watermark (F4.0)** | ES/EN clips incl. `< 1 s` (`24->16->24 kHz`, `T % 320 == 0`) | **`>= 99%`** detection rate. |
