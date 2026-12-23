# AI-First Codebase Documentation Schema (`docs/codebase/`)

Purpose: Provide a compact, deterministic, token-efficient Markdown registry under `docs/codebase/` so coding agents locate invariants, interfaces, and module ownership in minimal context tokens.

**Strict boundary:** Formal Microsoft Word (`.docx`) documents in `docs_oficiales/` belong exclusively to the **`docx-generator`** skill. `nuka-code-docs` writes Markdown only under `docs/codebase/`.

## 1. Directory Layout

```text
docs/codebase/
├── INDEX.md                 # Single-screen map: phase, 15 crates, 3 workers, Flutter, active Spike status
├── INVARIANTS.md            # Cross-cutting hard invariants & exact enforcement locations
├── TRACEABILITY.md          # Compact 62-requirement matrix (RF/RNF/RLEG/RHW -> files -> tests -> gate)
├── SPIKE_LOG.md             # Day-1 Spike measurements (SSM canary, VRAM, Jinja SHA, Docling, SQLCipher)
├── CHANGE_LOG.md            # Reverse-chronological log of Gate 5 synced changes
├── crates/                  # One card per Cargo crate (15 exact targets)
│   ├── nuka-domain.md
│   ├── nuka-ports.md
│   ├── nuka-infra-common.md
│   ├── nuka-application.md
│   ├── nuka-adapters-sqlcipher.md
│   ├── nuka-adapters-ai.md
│   ├── nuka-adapters-mcp.md
│   ├── nuka-adapters-push.md
│   ├── nuka-server.md
│   ├── pack-personal.md
│   ├── pack-search.md
│   ├── pack-domotics.md
│   ├── pack-corporate.md
│   ├── nuka-tts-worker.md
│   └── nuka-gpu-gateway.md
├── workers/                 # One card per Python runtime worker (3 exact targets)
│   ├── rag_ner_worker_py.md
│   ├── doc_ingest_worker_py.md
│   └── media_batch_worker_py.md
└── flutter/                 # One card for core + one per feature under client_flutter/lib/features/
    ├── core.md
    └── <feature_name>.md
```

## 2. Token-Efficiency Rules

- Target **`<= 60` lines** per module card and **`<= 100` lines** for `INDEX.md`.
- Prefer dense key-value tables and exact file paths over narrative paragraphs.
- Link to `docs/01..04` rather than copying specification text.
- Omit boilerplate intros, marketing language, and duplicate changelogs inside cards.
- Use ASCII `-` only; zero `U+2014`, `U+2013`, `U+2713`, or emojis.

## 3. Module Card Template

```markdown
# Module: `<name>` (`core/ | packs/ | bins/ | workers/ | client_flutter/`)

- **Status:** `PRE-CODE | ACTIVE | DEFERRED`
- **Owner Skill:** `<nuka-...>`
- **Phase:** `F0 | F1A | F1B | F1C-core | F1D | F2 | F3 | F4.0`
- **Requirements:** `RF-XX, RNF-XX, RLEG-XX`
- **ADRs:** `ADR-XXX`

## Responsibility
1-2 sentences stating exact responsibility and explicit non-responsibilities.

## Key Interfaces & Entry Points
- `path/to/file.rs`: `pub trait Foo` / `pub struct Bar` / `POST /api/v1/...`

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`
- Forbidden: `ort`, `aws-lc-*`, `reqwest`, direct wall-clock calls

## Invariants Enforced
- Short bullet list referencing exact invariant IDs or SQL triggers/CHECKs.

## Tests & Gates
- Unit/proptest: `tests/...`
- Integration/fuzz: `...`
- Coverage target: `>= 85%` (`domain`/`application`) | `>= 75%` (other Rust) | `>= 80%` (Python/Flutter core)
```

## 4. `SPIKE_LOG.md` Required Entries (Day-1 Spike)

Track binary Pass/Fail outcomes with measured numbers and commit SHA:
1. `rusqlite >= 0.44.0` + `SQLCipher >= 4.21.0 (4.21.0 bundled / 4.22.0 estable)` / `SQLite >= 3.55.0` + `sqlite-vec 0.1.9` + `soft_heap_limit64(96 MiB)` + `0 aws-lc-*`.
2. `Qwen3.5-4B` peak VRAM (`-c 4096` vs `-c 8192` `<= 5.2 GB` with Flutter + browser) + **SSM/Gated DeltaNet canary bleed** (`POST /slots/{i}?action=erase`; fallback to `Gemma 4 E4B` if bleed).
3. `chat_template_kwargs.enable_thinking` toggle + `reasoning-budget = 1024` + `<think>` strip + Jinja GGUF SHA-256.
4. `docling-slim[convert-core,format-pdf,feat-ocr-rapidocr-onnx]` `0 torch` check (fallback: `docling-parse` + `RapidOCR` + `pypdfium2`).
5. Initial `models.lock.json` SHA-256 + magic-header digests recorded.
6. AppArmor `/etc/apparmor.d/bwrap-userns-restrict` (`userns,`) + `unshare -r -n true` + `Delegate=yes` + `LimitMEMLOCK=64M` validated on WSL2 `Ubuntu 26.04 LTS`.
