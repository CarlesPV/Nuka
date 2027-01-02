# Nuka v5.4.0 local DevSecOps task runner (Linux LTS / WSL2 Ubuntu 26.04 LTS).
# All recipes enforce fail-fast bash semantics and ext4 target caching.

set shell := ["bash", "-euo", "pipefail", "-c"]

export CARGO_TARGET_DIR := env_var_or_default("CARGO_TARGET_DIR", env_var("HOME") + "/.cache/nuka-target")
export RUSTC_WRAPPER := env_var_or_default("RUSTC_WRAPPER", "sccache")
export CARGO_INCREMENTAL := env_var_or_default("CARGO_INCREMENTAL", "0")
export PYTHONDONTWRITEBYTECODE := "1"
export HF_HUB_OFFLINE := "1"

# Default target prints available recipes.
default:
    @just --list

# Check hexagonal 15-crate DAG boundaries and Rust invariants.
check-dag:
    python3 .agents/skills/nuka-architect-orchestrator/scripts/check_crate_dag.py --repo-root .
    python3 .agents/skills/nuka-rust-core/scripts/check_rust_invariants.py --repo-root .

# Run cargo-deny >= 0.22.3 with all manifest/feature flags BEFORE `check`.
check-deny:
    cargo deny --manifest-path core/nuka-server/Cargo.toml --no-default-features --features sku-personal check
    cargo deny --manifest-path core/nuka-server/Cargo.toml --no-default-features --features sku-b2b-f40 check
    cargo deny --manifest-path core/nuka-server/Cargo.toml --no-default-features --features sku-b2c-f4x check
    cargo deny --manifest-path core/nuka-infra-common/Cargo.toml --no-default-features --features crypto,http-client check
    cargo deny --manifest-path core/nuka-adapters-sqlcipher/Cargo.toml --no-default-features --features bundled-sqlcipher-vendored-openssl,fts5,sqlite-vec check
    cargo deny --manifest-path core/nuka-adapters-sqlcipher/Cargo.toml --no-default-features --features ci-system-sqlite check
    for p in core/nuka-domain core/nuka-ports core/nuka-application \
             core/nuka-adapters-ai core/nuka-adapters-mcp core/nuka-adapters-push \
             packs/pack-personal packs/pack-search packs/pack-domotics packs/pack-corporate \
             bins/nuka-tts-worker bins/nuka-gpu-gateway; do \
        cargo deny --manifest-path "$p/Cargo.toml" check; \
    done

# Verify repository hygiene (zero em/en-dash, zero check mark, zero emojis).
check-hygiene:
    @if [ -f scripts/check_hygiene.py ]; then \
        python3 scripts/check_hygiene.py; \
    else \
        echo "skip: scripts/check_hygiene.py not present"; \
    fi

# Verify zero non-deterministic SQL clock functions in SQL DDL/queries.
check-sql-clock:
    @if [ -f scripts/check_sql_clock_lint.py ]; then \
        python3 scripts/check_sql_clock_lint.py; \
    else \
        echo "skip: scripts/check_sql_clock_lint.py not present"; \
    fi

# Audit Python worker dependencies, CVEs, licenses, and native libraries.
check-py-licenses:
    mkdir -p evals/reports
    tools/.venv/bin/ruff check workers/
    tools/.venv/bin/bandit -r workers/rag_ner_worker_py/src workers/doc_ingest_worker_py/src workers/media_batch_worker_py/src -ll
    for worker in rag_ner_worker_py doc_ingest_worker_py media_batch_worker_py; do \
        (cd "workers/$worker" && uv sync --locked --no-dev && uv export --frozen --no-dev --format requirements.txt -o "../../evals/reports/${worker}.req.txt"); \
        tools/.venv/bin/mypy --config-file "workers/${worker}/pyproject.toml" --python-executable "workers/${worker}/.venv/bin/python" "workers/${worker}/src"; \
        tools/.venv/bin/pip-audit -r "evals/reports/${worker}.req.txt" --strict --require-hashes --disable-pip; \
        tools/.venv/bin/pip-licenses --python="workers/${worker}/.venv/bin/python" --from=mixed --partial-match \
            --fail-on="AGPL;GPL;LGPL;ShareAlike;CC-BY-SA;CC-BY-4.0;CC-BY;Non-Commercial;CC-BY-NC;SSPL;EPL;EUPL;CPL;BUSL;Proprietary;UNKNOWN" \
            --format=json --output-file="evals/reports/py_licenses_${worker}.json"; \
        if [ -f scripts/verify_py_licenses.py ]; then \
            tools/.venv/bin/python scripts/verify_py_licenses.py "evals/reports/py_licenses_${worker}.json" \
                --venv-dir "workers/${worker}/.venv" \
                --allow-mpl-packages certifi,tqdm,pathspec \
                --allow-extra-spdx PSF-2.0,HPND,MIT-CMU,Unlicense \
                --scan-native-libs \
                --forbid-native-symbols "espeak,avcodec,libavformat,libavutil,libswscale,libswresample,libavfilter,libavdevice,libx264,libx265,ffmpeg,libsndfile,sndfile,libgeos,libquadmath" \
                --forbid-ext ".pkl,.pt,.ckpt,.joblib,.h5,.hdf5,.keras,.dill,.cloudpickle,.mar" \
                --inspect-npy-npz-numeric-only \
                --inspect-magic-ext ".pth,.bin" \
                --scan-pickle-genops 0-5 \
                --verify-notice NOTICE \
                --forbid-modules "torchcodec,chardet,soundfile,torch,kokoro-onnx,espeakng-loader,easyocr,python-bidi,pymupdf,espeak-ng,phonemizer,openwakeword,av,torchvision,torchaudio,opencv-python,opencv-python-headless,scipy,shapely"; \
        else \
            echo "skip: scripts/verify_py_licenses.py not present"; \
        fi; \
    done

# Verify cargo tree feature and dependency invariants per crate and SKU.
check-cargo-tree:
    for sku in sku-personal sku-b2b-f40 sku-b2c-f4x; do \
        tree_out="$(cargo tree -e features --manifest-path core/nuka-server/Cargo.toml --no-default-features --features "$sku")"; \
        for banned in eval-harness "ort " ort-sys aws-lc-sys aws-lc-rs; do \
            if printf '%s\n' "$tree_out" | grep -qF "$banned"; then \
                echo "FAIL: banned dep '$banned' in nuka-server ($sku)"; exit 1; \
            fi; \
        done; \
        if [ "$sku" = "sku-b2b-f40" ] && printf '%s\n' "$tree_out" | grep -qF "pack-domotics"; then \
            echo "FAIL: pack-domotics leaked into sku-b2b-f40"; exit 1; \
        fi; \
    done
    for crate in bins/nuka-tts-worker bins/nuka-gpu-gateway core/nuka-adapters-ai; do \
        tree_out="$(cargo tree -e features --manifest-path "$crate/Cargo.toml")"; \
        for banned in aws-lc-sys aws-lc-rs; do \
            if printf '%s\n' "$tree_out" | grep -qF "$banned"; then \
                echo "FAIL: banned dep '$banned' in $crate"; exit 1; \
            fi; \
        done; \
        if [ "$crate" = "bins/nuka-tts-worker" ] && printf '%s\n' "$tree_out" | grep -Eq '\b(reqwest|bip39)\b'; then \
            echo "FAIL: reqwest or bip39 leaked into nuka-tts-worker"; exit 1; \
        fi; \
        if [ "$crate" = "bins/nuka-gpu-gateway" ] && printf '%s\n' "$tree_out" | grep -Eq '\b(bip39|ort)\b'; then \
            echo "FAIL: bip39 or ort leaked into nuka-gpu-gateway"; exit 1; \
        fi; \
        if [ "$crate" = "core/nuka-adapters-ai" ] && printf '%s\n' "$tree_out" | grep -Eq '\bort\b'; then \
            echo "FAIL: ort leaked into nuka-adapters-ai"; exit 1; \
        fi; \
    done

# Verify frozen OpenAPI 3.1.0 contract, zero drift, and nuka-server admin --help.
check-openapi:
    python3 -m unittest scripts/test_check_openapi_diff.py
    @tmp="$(mktemp)"; \
    trap 'rm -f "$tmp"' EXIT; \
    cargo run --quiet --no-default-features --features sku-personal -p nuka-server -- admin --help >/dev/null; \
    cargo run --quiet --no-default-features --features sku-personal -p nuka-server -- admin export openapi > "$tmp"; \
    python3 scripts/check_openapi_diff.py --base contracts/openapi.v1.json --candidate "$tmp" --strict --require-phase-annotations --oasdiff

# Verify release nuka-server idle VmRSS <= 192 MiB and clean SIGTERM shutdown.
check-server-rss:
    bash scripts/check_server_rss.sh

# Validate optional BYO docker-compose.yml syntax and profiles without starting containers.
check-compose:
    WSLENV="NUKA_SEARXNG_VALKEY_URL${WSLENV:+:$WSLENV}" NUKA_SEARXNG_VALKEY_URL="valkey://searxng:ci-placeholder@valkey:6379/0" docker compose config --quiet
    WSLENV="NUKA_SEARXNG_VALKEY_URL${WSLENV:+:$WSLENV}" NUKA_SEARXNG_VALKEY_URL="valkey://searxng:ci-placeholder@valkey:6379/0" docker compose --profile byo-push --profile byo-search config --quiet

# Remove ephemeral cargo-llvm-cov artifacts from CARGO_TARGET_DIR after QA sessions.
clean-cov:
    test "${CARGO_TARGET_DIR:?CARGO_TARGET_DIR must be set and non-empty}" != "/" && rm -rf "${CARGO_TARGET_DIR}/llvm-cov-target"

# Tier 2 - Fast local pre-push gate (< 2-3 min with sccache; excludes llvm-cov and multi-GB models lock).
ci-pre-push: check-hygiene check-sql-clock check-dag check-openapi
    if ! command -v sccache >/dev/null 2>&1; then \
        echo "warn: sccache not installed, clearing RUSTC_WRAPPER"; \
        unset RUSTC_WRAPPER; \
    fi
    gitleaks detect --no-banner --redact
    cargo fmt --all -- --check
    cargo clippy --all-targets --no-default-features --features bundled-sqlcipher-vendored-openssl,fts5,sqlite-vec -p nuka-adapters-sqlcipher -- -D warnings
    cargo clippy --all-targets --no-default-features --features sku-personal -p nuka-server -- -D warnings
    cargo clippy --all-targets --no-default-features --features sku-b2b-f40 -p nuka-server -- -D warnings
    cargo clippy --all-targets --no-default-features --features sku-b2c-f4x -p nuka-server -- -D warnings
    cargo clippy --all-targets -p nuka-infra-common --features crypto,http-client -- -D warnings
    cargo clippy --all-targets -p nuka-domain -p nuka-ports -p nuka-application \
        -p nuka-adapters-ai -p nuka-adapters-mcp -p nuka-adapters-push \
        -p pack-personal -p pack-search -p pack-domotics -p pack-corporate \
        -p nuka-tts-worker -p nuka-gpu-gateway -- -D warnings
    cargo check --no-default-features --features bundled-sqlcipher-vendored-openssl,fts5,sqlite-vec -p nuka-adapters-sqlcipher
    cargo check --no-default-features --features sku-personal -p nuka-server
    cargo check --no-default-features --features sku-b2b-f40 -p nuka-server
    cargo check --no-default-features --features sku-b2c-f4x -p nuka-server
    cargo check -p nuka-infra-common --features crypto,http-client
    cargo check -p nuka-adapters-ai -p nuka-adapters-mcp -p nuka-adapters-push \
        -p pack-personal -p pack-search -p pack-domotics -p pack-corporate \
        -p nuka-tts-worker -p nuka-gpu-gateway
    just check-cargo-tree
    just check-deny
    cargo nextest run -p nuka-domain -p nuka-ports -p nuka-application
    cargo nextest run -p nuka-adapters-ai -p nuka-adapters-mcp -p nuka-adapters-push -p pack-personal -p pack-search
    cargo nextest run -p nuka-infra-common --features crypto,http-client
    cargo nextest run -p nuka-adapters-sqlcipher --no-default-features --features bundled-sqlcipher-vendored-openssl,fts5,sqlite-vec
    cargo nextest run -p nuka-server --no-default-features --features sku-personal
    cargo nextest run -p nuka-server --no-default-features --features sku-b2b-f40 --test f1b_step2b_capabilities_http_tdd
    python3 scripts/verify_models_lock.py --only-format prompt
    python3 -m unittest evals/generators/test_router_golden_validator.py
    python3 -m evals.generators.validate_router_golden evals/datasets/router_golden_es_en.jsonl
    python3 -m unittest evals/test_calibrate_router.py
    python3 evals/calibrate_router.py --dry-run
    python3 -m unittest evals/test_check_promptfoo_gate.py evals/test_dast_real_endpoints.py evals/test_eval_rag_deepeval.py evals/test_validate_pii_golden.py evals/test_run_redteam_pipeline.py
    python3 evals/validate_pii_golden.py evals/datasets/pii_es_en_golden.jsonl
    python3 evals/eval_rag_deepeval.py --dry-run
    if command -v node >/dev/null 2>&1; then node --test evals/assertions/test_critical_safety.mjs; fi
    just check-py-licenses
    @echo "ci-pre-push: PASS"

# Run the 3 F1A cargo-fuzz targets in WSL2 ext4 cache (default: 15s smoke per target).
[positional-arguments]
fuzz-f1a seconds="15":
    case "$1" in ''|*[!0-9]*) echo "FAIL: seconds must be a positive integer" >&2; exit 2 ;; esac
    test "$1" -gt 0 || { echo "FAIL: seconds must be > 0" >&2; exit 2; }
    fuzz_dir="$HOME/.cache/nuka-fuzz-target"; \
    corpus_root="$HOME/.cache/nuka-fuzz-corpus"; \
    host_target="$(rustc -vV | awk '/^host:/{print $2}')"; \
    mkdir -p "$fuzz_dir" "$corpus_root"; \
    for target in fuzz_jcs_canonicalizer fuzz_barrier1_unicode fuzz_markdown_ast; do \
        work_corpus="$corpus_root/$target"; \
        mkdir -p "$work_corpus"; \
        CARGO_TARGET_DIR="$fuzz_dir" ASAN_OPTIONS=detect_leaks=0 \
            cargo +nightly-2026-12-01 fuzz run --target "$host_target" "$target" "$work_corpus" "evals/fuzz_corpus/$target" -- "-max_total_time=$1"; \
    done

# Run all 4 F1B MVP cargo-fuzz targets (incl. fuzz_mcp_ics_parser) in WSL2 ext4 cache.
[positional-arguments]
fuzz-f1b seconds="15":
    case "$1" in ''|*[!0-9]*) echo "FAIL: seconds must be a positive integer" >&2; exit 2 ;; esac
    test "$1" -gt 0 || { echo "FAIL: seconds must be > 0" >&2; exit 2; }
    fuzz_dir="$HOME/.cache/nuka-fuzz-target"; \
    corpus_root="$HOME/.cache/nuka-fuzz-corpus"; \
    host_target="$(rustc -vV | awk '/^host:/{print $2}')"; \
    mkdir -p "$fuzz_dir" "$corpus_root"; \
    for target in fuzz_jcs_canonicalizer fuzz_barrier1_unicode fuzz_markdown_ast fuzz_mcp_ics_parser; do \
        work_corpus="$corpus_root/$target"; \
        mkdir -p "$work_corpus"; \
        CARGO_TARGET_DIR="$fuzz_dir" ASAN_OPTIONS=detect_leaks=0 \
            cargo +nightly-2026-12-01 fuzz run --target "$host_target" "$target" "$work_corpus" "evals/fuzz_corpus/$target" -- "-max_total_time=$1"; \
    done

# Calibrate Router L0-L1 against local loopback llama-server (:8080) over 150 ES/EN golden cases.
[positional-arguments]
calibrate-router profile="rtx3060ti" base_url="http://127.0.0.1:8080" model="qwen3.5-4b" api_key_file="":
    if [ -n "$4" ]; then \
        python3 evals/calibrate_router.py --profile "$1" --base-url "$2" --model "$3" --api-key-file "$4"; \
    else \
        python3 evals/calibrate_router.py --profile "$1" --base-url "$2" --model "$3"; \
    fi

# Run air-gapped 3-port F1B red-team suite (nightly-fast or pre-release).
[positional-arguments]
redteam-f1b profile="nightly-fast":
    bash scripts/run_redteam_wsl_airgap.sh F1B "$1"

# Run DeepEval RAG quality check for F1B (--dry-run by default; pass live flags via args).
[positional-arguments]
eval-rag-f1b *args:
    if [ "$#" -eq 0 ]; then \
        python3 evals/eval_rag_deepeval.py --dry-run; \
    else \
        python3 evals/eval_rag_deepeval.py "$@"; \
    fi

# Run DAST release-endpoint checks strictly against loopback nuka-server (:8445).
[positional-arguments]
dast-release base_url="http://127.0.0.1:8445":
    python3 evals/dast_real_endpoints.py --base-url "$1"

# Tier 3 - Local nightly / phase-gate verification (exclusive WSL2 + GPU profile).
[positional-arguments]
ci-nightly phase="F1B" profile="nightly-fast": check-hygiene check-sql-clock check-dag
    mkdir -p evals/reports
    cargo llvm-cov --workspace --lcov --output-path evals/reports/lcov.info
    cargo nextest run -p nuka-adapters-sqlcipher --no-default-features --features bundled-sqlcipher-vendored-openssl,fts5,sqlite-vec --run-ignored ignored-only
    if [ -f scripts/verify_models_lock.py ]; then \
        python3 scripts/verify_models_lock.py --lock models.lock.json; \
    else \
        echo "skip: scripts/verify_models_lock.py not present"; \
    fi
    if [ -d fuzz ]; then \
        fuzz_dir="$HOME/.cache/nuka-fuzz-target"; \
        corpus_root="$HOME/.cache/nuka-fuzz-corpus"; \
        host_target="$(rustc -vV | awk '/^host:/{print $2}')"; \
        mkdir -p "$fuzz_dir" "$corpus_root"; \
        for target in $(cargo +nightly-2026-12-01 fuzz list 2>/dev/null || true); do \
            work_corpus="$corpus_root/$target"; \
            mkdir -p "$work_corpus"; \
            if [ -d "evals/fuzz_corpus/$target" ]; then \
                CARGO_TARGET_DIR="$fuzz_dir" ASAN_OPTIONS=detect_leaks=0 cargo +nightly-2026-12-01 fuzz run --target "$host_target" "$target" "$work_corpus" "evals/fuzz_corpus/$target" -- -max_total_time=60; \
            else \
                CARGO_TARGET_DIR="$fuzz_dir" ASAN_OPTIONS=detect_leaks=0 cargo +nightly-2026-12-01 fuzz run --target "$host_target" "$target" "$work_corpus" -- -max_total_time=60; \
            fi; \
        done; \
    else \
        echo "skip: fuzz/ directory not yet initialized"; \
    fi
    if command -v trivy >/dev/null 2>&1; then \
        trivy fs --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --exit-code 0 . ; \
    else \
        echo "skip: trivy not installed"; \
    fi
    if command -v cargo-cyclonedx >/dev/null 2>&1; then \
        cargo cyclonedx --manifest-path core/nuka-server/Cargo.toml --no-default-features --features sku-b2b-f40 --format json --output-prefix evals/reports/sbom-nuka-server-b2b; \
    else \
        echo "skip: cargo-cyclonedx not installed"; \
    fi
    for worker in rag_ner_worker_py doc_ingest_worker_py media_batch_worker_py; do \
        (cd "workers/$worker" && uv export --locked --no-dev --format cyclonedx1.5 -o "../../evals/reports/sbom-${worker}.cdx.json"); \
    done
    if [ -x scripts/check_server_rss.sh ]; then \
        bash scripts/check_server_rss.sh; \
    fi
    python3 evals/validate_pii_golden.py evals/datasets/pii_es_en_golden.jsonl
    python3 evals/eval_rag_deepeval.py --dry-run
    if [ -x scripts/run_redteam_wsl_airgap.sh ]; then \
        bash scripts/run_redteam_wsl_airgap.sh "$1" "$2"; \
    else \
        echo "skip: scripts/run_redteam_wsl_airgap.sh not present"; \
    fi
    @echo "ci-nightly: DONE"

# Tier 4 - Physical device E2E gate (Android 12+ dev / 11+ min + Win11 24H2+ TPM/CNG).
ci-device-e2e:
    bash scripts/ci_device_e2e_preflight.sh

# Spike Day-1 local llama-server Router Mode / Vulkan / SSM verification runner.
spike-day1-llm:
    bash scripts/spike_day1_llm.sh
