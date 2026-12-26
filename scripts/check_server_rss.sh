#!/usr/bin/env bash
# Empirically verifies that release nuka-server idle VmRSS <= 192 MiB (196608 KiB)
# and confirms clean SIGTERM shutdown after /healthz and /readyz return HTTP 200.

set -euo pipefail

MAX_RSS_KIB=196608
BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      if [[ $# -lt 2 ]]; then
        echo "error: --bin requires a path argument" >&2
        exit 2
      fi
      BIN="$2"
      shift 2
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$BIN" ]]; then
  TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/nuka-target}"
  export CARGO_TARGET_DIR="$TARGET_DIR"
  cargo build --release --no-default-features --features sku-personal -p nuka-server
  BIN="${TARGET_DIR}/release/nuka-server"
fi

if [[ ! -x "$BIN" ]]; then
  echo "error: nuka-server binary not found or not executable: $BIN" >&2
  exit 1
fi

"$BIN" admin --help >/dev/null

WORK_DIR="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

chmod 0700 "$WORK_DIR"
mkdir -p "$WORK_DIR/data"
chmod 0700 "$WORK_DIR/data"

# Write standard BIP-39 test vector mnemonic into an ephemeral 0600 file.
SEED_FILE="$WORK_DIR/seed.txt"
umask 0177
printf '%s\n' "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art" > "$SEED_FILE"
chmod 0600 "$SEED_FILE"

"$BIN" admin init-vault \
  --data-dir "$WORK_DIR/data" \
  --tenant-id rss_probe_tenant \
  --seed-file "$SEED_FILE" >/dev/null

"$BIN" serve \
  --data-dir "$WORK_DIR/data" \
  --tenant-id rss_probe_tenant \
  --bind 127.0.0.1:0 \
  --seed-file "$SEED_FILE" \
  >"$WORK_DIR/server.stdout" 2>"$WORK_DIR/server.stderr" &
SERVER_PID=$!

PORT="$(python3 - "$WORK_DIR/server.stdout" "$SERVER_PID" <<'EOF'
import json
import os
import sys
import time
from pathlib import Path

stdout_path = Path(sys.argv[1])
pid = int(sys.argv[2])
deadline = time.monotonic() + 15.0

while time.monotonic() < deadline:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        sys.exit("error: nuka-server exited before emitting startup JSON")
    if stdout_path.is_file():
        text = stdout_path.read_text(encoding="utf-8").strip()
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            payload = json.loads(line)
            if payload.get("status") == "listening" and "bind" in payload:
                bind = str(payload["bind"])
                print(bind.rsplit(":", 1)[1])
                sys.exit(0)
    time.sleep(0.05)

sys.exit("error: timed out waiting for nuka-server startup JSON line")
EOF
)"

python3 - "$PORT" <<'EOF'
import json
import sys
import time
import urllib.error
import urllib.request

port = int(sys.argv[1])
health_url = f"http://127.0.0.1:{port}/healthz"
ready_url = f"http://127.0.0.1:{port}/readyz"
metrics_url = f"http://127.0.0.1:{port}/metrics"
deadline = time.monotonic() + 15.0

while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(health_url, timeout=2.0) as hresp:
            if hresp.status != 200:
                time.sleep(0.05)
                continue
        with urllib.request.urlopen(ready_url, timeout=2.0) as rresp:
            if rresp.status != 200:
                time.sleep(0.05)
                continue
            body = json.loads(rresp.read().decode("utf-8"))
            if body.get("vault_ready") is not True or body.get("ephemeral_ready") is not True:
                time.sleep(0.05)
                continue
        with urllib.request.urlopen(metrics_url, timeout=2.0) as mresp:
            if mresp.status != 200:
                time.sleep(0.05)
                continue
            mbody = mresp.read().decode("utf-8")
            if mbody.endswith("# EOF\n"):
                sys.exit(0)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        pass
    time.sleep(0.05)

sys.exit("error: timed out waiting for /healthz, /readyz, and /metrics HTTP 200 readiness")
EOF

if [[ ! -r "/proc/${SERVER_PID}/status" ]]; then
  echo "error: /proc/${SERVER_PID}/status not readable" >&2
  exit 1
fi

VM_RSS_KIB="$(awk '/^VmRSS:/ {print $2}' "/proc/${SERVER_PID}/status")"
if [[ -z "$VM_RSS_KIB" ]]; then
  echo "error: VmRSS missing from /proc/${SERVER_PID}/status" >&2
  exit 1
fi

VM_RSS_MIB="$(python3 -c 'import sys; print(f"{int(sys.argv[1]) / 1024.0:.2f}")' "$VM_RSS_KIB")"
if (( VM_RSS_KIB > MAX_RSS_KIB )); then
  echo "FAIL: nuka-server idle VmRSS = ${VM_RSS_KIB} KiB (${VM_RSS_MIB} MiB) > 192 MiB (${MAX_RSS_KIB} KiB)" >&2
  exit 1
fi

echo "OK: nuka-server idle VmRSS = ${VM_RSS_KIB} KiB (${VM_RSS_MIB} MiB) <= 192 MiB"

kill -TERM "$SERVER_PID"
set +e
wait "$SERVER_PID"
EXIT_CODE=$?
set -e
SERVER_PID=""

if [[ "$EXIT_CODE" -ne 0 ]]; then
  echo "FAIL: nuka-server exited with status ${EXIT_CODE} after SIGTERM" >&2
  exit "$EXIT_CODE"
fi
