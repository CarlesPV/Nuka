#!/usr/bin/env bash
# Nuka v5.4.0 - Tier 4 physical device E2E preflight diagnostic.
# Checks Android 12+ / Win11 24H2+ E2E prerequisites and prints the manual checklist.
#
# Modes:
#   --check-only  (default) Report PASS/WARN/MISSING; exit 0 even if USB hardware is absent.
#   --strict                Fail closed (exit 1) if any prerequisite reports MISSING.
#   --help                  Show usage and exit 0.

set -euo pipefail

MODE="check-only"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-only)
      MODE="check-only"
      shift
      ;;
    --strict)
      MODE="strict"
      shift
      ;;
    --help|-h)
      echo "Usage: bash scripts/ci_device_e2e_preflight.sh [--check-only | --strict]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      echo "Usage: bash scripts/ci_device_e2e_preflight.sh [--check-only | --strict]" >&2
      exit 2
      ;;
  esac
done

PASS_COUNT=0
WARN_COUNT=0
MISSING_COUNT=0

report_status() {
  local level="$1"
  local name="$2"
  local detail="$3"
  printf '[%-7s] %s: %s\n' "$level" "$name" "$detail"
  case "$level" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
    MISSING) MISSING_COUNT=$((MISSING_COUNT + 1)) ;;
  esac
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== Nuka Tier 4 Device E2E Preflight (mode=${MODE}) ==="

# 1. adb + connected Android 12+ device (API >= 31).
if command -v adb >/dev/null 2>&1; then
  adb_devices="$(adb devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1}' || true)"
  if [[ -n "$adb_devices" ]]; then
    matched_android12=0
    while IFS= read -r serial; do
      [[ -z "$serial" ]] && continue
      sdk="$(adb -s "$serial" shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r\n' || true)"
      if [[ "$sdk" =~ ^[0-9]+$ ]] && [[ "$sdk" -ge 31 ]]; then
        report_status "PASS" "android-device" "serial=${serial} ro.build.version.sdk=${sdk} (>= 31)"
        matched_android12=1
      else
        report_status "WARN" "android-device" "serial=${serial} sdk=${sdk:-unknown} (< 31, Android 12+ recommended)"
      fi
    done <<< "$adb_devices"
    if [[ "$matched_android12" -eq 0 ]]; then
      report_status "MISSING" "android-12-plus" "no connected device with ro.build.version.sdk >= 31"
    fi
  else
    report_status "MISSING" "android-device" "adb installed, no authorized USB device connected"
  fi
else
  report_status "MISSING" "adb" "adb binary not found on PATH"
fi

# 2. readelf -l 16 KB ELF alignment check when APKs or native .so artifacts are present.
if command -v readelf >/dev/null 2>&1; then
  mapfile -t so_files < <(find client_flutter/build -type f -name '*.so' 2>/dev/null || true)
  mapfile -t apk_files < <(find client_flutter/build -type f -name '*.apk' 2>/dev/null || true)

  if [[ ${#so_files[@]} -eq 0 && ${#apk_files[@]} -eq 0 ]]; then
    report_status "WARN" "elf-16kb" "readelf available, no APK or .so build artifacts under client_flutter/build/"
  else
    bad_elf=0
    checked_elf=0
    tmp_dir=""
    cleanup_tmp() {
      if [[ -n "$tmp_dir" && -d "$tmp_dir" ]]; then
        rm -rf "$tmp_dir"
      fi
    }
    trap cleanup_tmp EXIT

    check_so_alignment() {
      local target="$1"
      local aligns
      aligns="$(readelf -lW "$target" 2>/dev/null | awk '$1=="LOAD" {print $NF}' || true)"
      if [[ -z "$aligns" ]]; then
        return 0
      fi
      checked_elf=$((checked_elf + 1))
      while IFS= read -r al; do
        [[ -z "$al" ]] && continue
        # Validate hex/dec alignment strictly before arithmetic and require >= 16384 (0x4000).
        local val=0
        if [[ "$al" =~ ^0[xX][0-9a-fA-F]+$ ]]; then
          val=$((al))
        elif [[ "$al" =~ ^[0-9]+$ ]]; then
          val=$((10#$al))
        else
          report_status "MISSING" "elf-16kb" "${target} malformed LOAD align=${al}"
          bad_elf=1
          break
        fi
        if [[ "$val" -lt 16384 ]]; then
          report_status "MISSING" "elf-16kb" "${target} LOAD align=${al} (< 0x4000)"
          bad_elf=1
          break
        fi
      done <<< "$aligns"
    }

    for so in "${so_files[@]}"; do
      check_so_alignment "$so"
    done

    if [[ ${#apk_files[@]} -gt 0 ]]; then
      if command -v python3 >/dev/null 2>&1; then
        tmp_dir="$(mktemp -d)"
        for apk in "${apk_files[@]}"; do
          extracted_dir="${tmp_dir}/$(basename "$apk" .apk)"
          mkdir -p "$extracted_dir"
          python3 - "$apk" "$extracted_dir" <<'PY'
import stat, sys, zipfile
from pathlib import Path

MAX_SO_BYTES = 64 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024

apk_path = Path(sys.argv[1])
out_dir = Path(sys.argv[2]).resolve()
with zipfile.ZipFile(apk_path, "r") as zf:
    for info in zf.infolist():
        if info.is_dir():
            continue
        if not (info.filename.startswith("lib/") and info.filename.endswith(".so")):
            continue
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            raise RuntimeError(f"Refusing symlink entry in APK: {info.filename}")
        if info.file_size > MAX_SO_BYTES:
            raise RuntimeError(f"Refusing oversized .so entry ({info.file_size} bytes): {info.filename}")
        target = (out_dir / info.filename).resolve()
        if not target.is_relative_to(out_dir):
            raise RuntimeError(f"Unsafe zip entry: {info.filename}")
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with zf.open(info) as src, target.open("wb") as dst:
            while True:
                chunk = src.read(CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_SO_BYTES:
                    raise RuntimeError(f"Refusing oversized decompressed .so (> {MAX_SO_BYTES} bytes): {info.filename}")
                dst.write(chunk)
PY
          while IFS= read -r extracted_so; do
            [[ -z "$extracted_so" ]] && continue
            check_so_alignment "$extracted_so"
          done < <(find "$extracted_dir" -type f -name '*.so' 2>/dev/null || true)
        done
      else
        report_status "WARN" "elf-16kb-apk" "python3 missing; skipped unpacking ${#apk_files[@]} APK(s)"
      fi
    fi

    if [[ "$bad_elf" -eq 0 && "$checked_elf" -gt 0 ]]; then
      report_status "PASS" "elf-16kb" "checked ${checked_elf} ELF shared object(s); all LOAD segments >= 16 KB (0x4000)"
    elif [[ "$bad_elf" -eq 0 ]]; then
      report_status "WARN" "elf-16kb" "artifacts found, zero LOAD-bearing .so entries inspected"
    fi
  fi
else
  report_status "MISSING" "readelf" "readelf binary not found on PATH (install binutils)"
fi

# 3. docker compose BYO profiles (ntfy + SearXNG/Valkey) syntax validation.
if command -v docker >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
  if WSLENV="NUKA_SEARXNG_VALKEY_URL${WSLENV:+:$WSLENV}" \
      NUKA_SEARXNG_VALKEY_URL="valkey://searxng:preflight-placeholder@valkey:6379/0" \
      docker compose --profile byo-push --profile byo-search config --quiet >/dev/null 2>&1; then
    report_status "PASS" "docker-compose-byo" "byo-push (ntfy) and byo-search (SearXNG/Valkey) config valid"
  else
    report_status "MISSING" "docker-compose-byo" "docker compose config --quiet failed for BYO profiles"
  fi
else
  report_status "WARN" "docker-compose-byo" "docker CLI not available or docker-compose.yml missing"
fi

# 4. evals/gen_test_certs.py + openssl availability.
if [[ -f evals/gen_test_certs.py ]]; then
  if command -v openssl >/dev/null 2>&1; then
    report_status "PASS" "gen-test-certs" "evals/gen_test_certs.py present and openssl available"
  else
    report_status "WARN" "gen-test-certs" "evals/gen_test_certs.py present, openssl binary missing"
  fi
else
  report_status "MISSING" "gen-test-certs" "evals/gen_test_certs.py not found"
fi

# 5. Flutter workspace readiness.
if [[ -f client_flutter/pubspec.yaml ]]; then
  if command -v flutter >/dev/null 2>&1; then
    report_status "PASS" "flutter-workspace" "client_flutter/pubspec.yaml present and flutter CLI available"
  else
    report_status "WARN" "flutter-workspace" "client_flutter/pubspec.yaml present, flutter CLI not on PATH"
  fi
else
  report_status "MISSING" "flutter-workspace" "client_flutter/pubspec.yaml not found"
fi

echo ""
echo "=== Manual Device E2E Verification Checklist ==="
echo "Android 12+ (target dev; Android 11+ min):"
echo "  [ ] 1. QR PoP pairing, 6-digit SAS verification, server_confirm_otp, offline X.509 + TUF CRL."
echo "  [ ] 2. Opaque wk_* push wake_id over self-hosted ntfy TLS :2586 (never public ntfy.sh)."
echo "  [ ] 3. L3 hardware ES256 DER low-S signing, APPROVE_EDITED HTTP 422 rejection, and reconcile (UNKNOWN_EXTERNAL_OUTCOME)."
echo "  [ ] 4. Device revocation propagation < 500 ms across active REST and WSS ticket sessions."
echo "  [ ] 5. FLAG_SECURE enabled on sensitive screens, zero plaintext tokens in logs/backups, MASVS spot check."
echo "  [ ] 6. Silero VAD PTT / barge-in behavior and 16 KB ELF page alignment on install."
echo "Windows 11 24H2+ desktop:"
echo "  [ ] 7. Flutter desktop pairing + CNG/TPM 2.0 ES256 DER low-S signing and L3 reconcile."
echo "  [ ] 8. SPKI pinning, < 500 ms revocation, and adaptive layout + NVDA screen reader check."
echo ""
echo "Summary: PASS=${PASS_COUNT} WARN=${WARN_COUNT} MISSING=${MISSING_COUNT}"

if [[ "$MODE" == "strict" && "$MISSING_COUNT" -gt 0 ]]; then
  echo "FAIL: strict preflight failed with ${MISSING_COUNT} missing prerequisite(s)." >&2
  exit 1
fi
exit 0
