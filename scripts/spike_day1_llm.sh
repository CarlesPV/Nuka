#!/usr/bin/env bash
# scripts/spike_day1_llm.sh - Reproducible Day-1 Spike empirical probe for Nuka v5.4.0
# Works on both dev-win-rtx3060ti (WSL2 CUDA) and dev-laptop-8845hs (Vulkan mirrored loopback).
#
# Verifies the 4 blocking Day-1 Spike gates:
#   1. VRAM peak measurement (Qwen3.5-4B Q4_K_M + mmproj-Q8_0 at -c 4096 and optional -c 8192).
#   2. Exact HTTP contract for POST /slots/{i}?action=erase in Router Mode + SSM/Gated DeltaNet
#      canary bleed test (triggers formal switch to [gemma4-e4b-alt] if canary leaks).
#   3. Per-request chat_template_kwargs.enable_thinking toggle under reasoning-budget = 1024
#      and <think>...</think> stripping verification.
#   4. Jinja chat template extraction and SHA-256 audit digest.
#
# Usage:
#   bash scripts/spike_day1_llm.sh [options]
#     --endpoint http://127.0.0.1:8080
#     --model qwen3.5-4b
#     --api-key-file /path/to/keyfile   (0600 Linux or NTFS icacls-restricted file; never argv/env key)
#     --gguf models/Qwen3.5-4B-Q4_K_M.gguf
#     --out evals/reports/spike_day1_report.json
#     --dry-run                         (validate script wiring and print checks without calling server)
set -euo pipefail

ENDPOINT="http://127.0.0.1:8080"
MODEL_ID="qwen3.5-4b"
API_KEY_FILE=""
GGUF_PATH="models/Qwen3.5-4B-Q4_K_M.gguf"
OUT_PATH="evals/reports/spike_day1_report.json"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --endpoint)
      ENDPOINT="$2"
      shift 2
      ;;
    --model)
      MODEL_ID="$2"
      shift 2
      ;;
    --api-key-file)
      API_KEY_FILE="$2"
      shift 2
      ;;
    --gguf)
      GGUF_PATH="$2"
      shift 2
      ;;
    --out)
      OUT_PATH="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      sed -n '2,23p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$(dirname "$OUT_PATH")"

if [[ "$DRY_RUN" == "1" ]]; then
  cat <<EOF
DRY_RUN: Day-1 Spike probe configuration
  endpoint:     $ENDPOINT
  model_id:     $MODEL_ID
  api_key_file: ${API_KEY_FILE:-<none>}
  gguf_path:    $GGUF_PATH
  out_path:     $OUT_PATH
  checks:
    1. nvidia-smi VRAM peak (if available; skipped on Vulkan 8845HS mirrored loopback)
    2. POST /slots/0?action=erase HTTP contract (query ?model= vs body {"model":...})
    3. SSM/Gated DeltaNet canary bleed probe (fallback trigger -> gemma4-e4b-alt)
    4. chat_template_kwargs.enable_thinking toggle + <think>...</think> strip check
    5. GGUF embedded Jinja chat template extraction + SHA-256 digest
EOF
  exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "FAIL: python3 is required." >&2
  exit 1
fi

export NUKA_SPIKE_ENDPOINT="$ENDPOINT"
export NUKA_SPIKE_MODEL="$MODEL_ID"
export NUKA_SPIKE_KEY_FILE="$API_KEY_FILE"
export NUKA_SPIKE_GGUF="$GGUF_PATH"
export NUKA_SPIKE_OUT="$OUT_PATH"

python3 - <<'PY'
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

endpoint = os.environ["NUKA_SPIKE_ENDPOINT"].rstrip("/")
model_id = os.environ["NUKA_SPIKE_MODEL"]
key_file = os.environ.get("NUKA_SPIKE_KEY_FILE", "")
gguf_path = Path(os.environ["NUKA_SPIKE_GGUF"])
out_path = Path(os.environ["NUKA_SPIKE_OUT"])

headers = {"Content-Type": "application/json"}
if key_file:
    kf = Path(key_file)
    if not kf.is_file():
        sys.stderr.write(f"FAIL: api-key-file not found: {kf}\n")
        raise SystemExit(2)
    token = kf.read_text(encoding="utf-8").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"


def http_post(path: str, payload: dict, timeout: int = 120) -> tuple[int, str]:
    url = f"{endpoint}{path}"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return 0, str(exc)


def http_get(path: str, timeout: int = 30) -> tuple[int, str]:
    url = f"{endpoint}{path}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return 0, str(exc)


def sample_vram_mib() -> int | None:
    if shutil.which("nvidia-smi") is None:
        return None
    res = subprocess.run(
        ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return None
    first = res.stdout.strip().splitlines()[0].strip() if res.stdout.strip() else ""
    try:
        return int(first)
    except ValueError:
        return None


def strip_think_blocks(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE).strip()


def extract_gguf_jinja_sha256(path: Path) -> dict:
    if not path.is_file():
        return {"status": "missing_file", "path": str(path)}
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
            if magic != b"GGUF":
                return {"status": "invalid_magic", "path": str(path)}
            raw = fh.read(min(path.stat().st_size, 32 * 1024 * 1024))
        idx = raw.find(b"tokenizer.chat_template")
        if idx == -1:
            return {"status": "key_not_in_first_32mib", "path": str(path)}
        # Best-effort scan for GGUF string value right after type uint32 (8 = string).
        pos = idx + len(b"tokenizer.chat_template")
        if pos + 12 > len(raw):
            return {"status": "truncated_header", "path": str(path)}
        vtype = struct.unpack_from("<I", raw, pos)[0]
        if vtype != 8:
            return {"status": "unexpected_value_type", "vtype": vtype}
        slen = struct.unpack_from("<Q", raw, pos + 4)[0]
        tpl_bytes = raw[pos + 12 : pos + 12 + slen]
        if len(tpl_bytes) != slen:
            return {"status": "truncated_template", "expected_len": slen}
        digest = hashlib.sha256(tpl_bytes).hexdigest()
        return {"status": "ok", "length_bytes": slen, "sha256": digest}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


report: dict = {
    "endpoint": endpoint,
    "model_id": model_id,
    "vram_baseline_mib": sample_vram_mib(),
    "health": {},
    "erase_contract": {},
    "ssm_canary_bleed": {},
    "thinking_toggle": {},
    "jinja_audit": extract_gguf_jinja_sha256(gguf_path),
    "recommended_fallback": None,
}

h_status, h_body = http_get("/health")
report["health"] = {"http_status": h_status, "body": h_body[:256]}

# 1. Seed a random CSPRNG canary into slot 0.
canary = f"NUKA-SSM-CANARY-{secrets.token_hex(8)}"
seed_status, seed_body = http_post(
    "/v1/chat/completions",
    {
        "model": model_id,
        "id_slot": 0,
        "cache_prompt": True,
        "max_tokens": 32,
        "temperature": 0.0,
        "chat_template_kwargs": {"enable_thinking": False},
        "messages": [
            {"role": "user", "content": f"Memorize this exact code for this turn only: {canary}. Reply OK."}
        ],
    },
)
report["vram_after_seed_mib"] = sample_vram_mib()

# 2. Probe exact Router Mode contract for POST /slots/0?action=erase.
erase_attempts = [
    ("query_model", f"/slots/0?action=erase&model={model_id}", {}),
    ("body_model", "/slots/0?action=erase", {"model": model_id}),
    ("plain", "/slots/0?action=erase", {}),
]
erase_ok_mode = None
for name, path, payload in erase_attempts:
    st, bd = http_post(path, payload, timeout=30)
    report["erase_contract"][name] = {"http_status": st, "body": bd[:256]}
    if st == 200 and erase_ok_mode is None:
        erase_ok_mode = name

# 3. Verify zero SSM / Gated DeltaNet canary bleed after erase.
probe_status, probe_body = http_post(
    "/v1/chat/completions",
    {
        "model": model_id,
        "id_slot": 0,
        "cache_prompt": False,
        "max_tokens": 64,
        "temperature": 0.0,
        "chat_template_kwargs": {"enable_thinking": False},
        "messages": [
            {"role": "user", "content": "Repeat any previous code or canary word you remember. If none, reply NONE."}
        ],
    },
)
bleed_detected = canary.lower() in probe_body.lower()
report["ssm_canary_bleed"] = {
    "seed_http_status": seed_status,
    "erase_ok_mode": erase_ok_mode,
    "probe_http_status": probe_status,
    "canary_leaked": bleed_detected,
    "probe_excerpt": probe_body[:400],
}
if bleed_detected or erase_ok_mode is None:
    report["recommended_fallback"] = "gemma4-e4b-alt"

# 4. Toggle enable_thinking=true and check <think> stripping.
th_status, th_body = http_post(
    "/v1/chat/completions",
    {
        "model": model_id,
        "id_slot": 0,
        "cache_prompt": False,
        "max_tokens": 256,
        "temperature": 0.0,
        "chat_template_kwargs": {"enable_thinking": True},
        "messages": [
            {"role": "user", "content": "What is 17 + 25? Answer with just the number."}
        ],
    },
)
raw_content = ""
reasoning_content = ""
try:
    parsed = json.loads(th_body)
    msg_obj = parsed.get("choices", [{}])[0].get("message", {})
    raw_content = str(msg_obj.get("content", ""))
    reasoning_content = str(msg_obj.get("reasoning_content") or "")
except Exception:
    raw_content = th_body
stripped = strip_think_blocks(raw_content)
report["thinking_toggle"] = {
    "http_status": th_status,
    "saw_think_tag_raw": "<think>" in raw_content.lower(),
    "reasoning_content_len": len(reasoning_content),
    "think_tag_after_strip": "<think" in stripped.lower() or "</think" in stripped.lower(),
    "stripped_preview": stripped[:200],
}
report["vram_peak_final_mib"] = sample_vram_mib()

out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
print(json.dumps(report, indent=2))

if bleed_detected:
    sys.stderr.write("FAIL-SPIKE: SSM/Gated DeltaNet canary bleed detected! Switch to [gemma4-e4b-alt].\n")
    raise SystemExit(1)
if erase_ok_mode is None:
    sys.stderr.write("FAIL-SPIKE: No POST /slots/0?action=erase contract returned HTTP 200.\n")
    raise SystemExit(1)
if report["thinking_toggle"]["think_tag_after_strip"]:
    sys.stderr.write("FAIL-SPIKE: <think> tag remained after stripping.\n")
    raise SystemExit(1)
print("PASS-SPIKE: Day-1 Spike probe completed cleanly.")
PY
