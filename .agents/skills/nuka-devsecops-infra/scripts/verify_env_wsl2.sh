#!/usr/bin/env bash
# Read-only environment diagnostic for Nuka v5.4.0 backend on Ubuntu 26.04 LTS / WSL2.
# Checks kernel, WSL2, bubblewrap, AppArmor bwrap profile, cgroup v2, unshare,
# rustup/cargo, uv, just, and sccache. Does not modify any system state.

set -u

PASS=0
WARN=0
FAIL=0

ok()   { echo "[OK]   $1"; PASS=$((PASS + 1)); }
warn() { echo "[WARN] $1"; WARN=$((WARN + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }

echo "=== Nuka v5.4.0 Linux/WSL2 Read-Only Environment Check ==="
echo ""

# 1. OS & Kernel
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "OS: ${PRETTY_NAME:-unknown}"
  case "${VERSION_ID:-}" in
    26.04|24.04) ok "Supported Ubuntu LTS release (${VERSION_ID})" ;;
    *) warn "Non-reference OS release (${PRETTY_NAME:-unknown}); target is Ubuntu 26.04 LTS" ;;
  esac
else
  warn "/etc/os-release not readable"
fi

KERNEL="$(uname -r)"
echo "Kernel: ${KERNEL}"
if printf '%s' "${KERNEL}" | grep -qi "microsoft"; then
  ok "WSL2 environment detected"
else
  ok "Native Linux kernel detected"
fi

# 2. cgroup v2
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  ok "cgroup v2 unified hierarchy available"
else
  fail "cgroup v2 not detected at /sys/fs/cgroup/cgroup.controllers"
fi

# 3. bubblewrap & AppArmor profile
if command -v bwrap >/dev/null 2>&1; then
  ok "bwrap installed: $(bwrap --version 2>/dev/null || echo 'present')"
else
  fail "bwrap missing (install bubblewrap)"
fi

if [ -f /etc/apparmor.d/bwrap-userns-restrict ]; then
  ok "AppArmor profile /etc/apparmor.d/bwrap-userns-restrict present"
elif [ -f /etc/apparmor.d/bwrap ]; then
  warn "Legacy /etc/apparmor.d/bwrap found; Ubuntu 26.04 LTS uses /etc/apparmor.d/bwrap-userns-restrict"
else
  warn "AppArmor profile /etc/apparmor.d/bwrap-userns-restrict missing (required when unprivileged userns restricted)"
fi

if [ -d /sys/fs/cgroup/user.slice/user-1000.slice ]; then
  ok "cgroup v2 delegation slice /sys/fs/cgroup/user.slice/user-1000.slice present"
else
  warn "cgroup v2 /sys/fs/cgroup/user.slice/user-1000.slice not found (verify systemd Delegate=yes)"
fi

if [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
  VAL="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
  echo "kernel.apparmor_restrict_unprivileged_userns = ${VAL}"
fi

# 4. unshare test (read-only user+net namespace check)
if command -v unshare >/dev/null 2>&1; then
  if unshare -r -n true >/dev/null 2>&1; then
    ok "unshare -r -n succeeded (kernel air-gap red-team ready)"
  else
    warn "unshare -r -n failed (check AppArmor / userns profile)"
  fi
else
  fail "unshare missing (install util-linux)"
fi

# 5. Core developer CLIs
check_cmd() {
  local cmd="$1"
  local label="$2"
  local severity="${3:-fail}"
  if command -v "${cmd}" >/dev/null 2>&1; then
    ok "${label} found: $(command -v "${cmd}")"
  else
    if [ "${severity}" = "warn" ]; then
      warn "${label} missing (${cmd})"
    else
      fail "${label} missing (${cmd})"
    fi
  fi
}

check_cmd rustup "rustup" fail
check_cmd cargo "cargo" fail
check_cmd uv "uv" fail
check_cmd just "just" warn
check_cmd sccache "sccache" warn
check_cmd restic "restic" warn
check_cmd gitleaks "gitleaks" warn

if command -v rustc >/dev/null 2>&1; then
  echo "rustc: $(rustc --version)"
fi
if command -v cargo >/dev/null 2>&1; then
  if cargo deny --version >/dev/null 2>&1; then
    ok "cargo-deny: $(cargo deny --version)"
  else
    warn "cargo-deny not installed"
  fi
fi

# 6. Optional WSL2 CUDA passthrough check
if [ -e /dev/dxg ]; then
  ok "WSL2 CUDA device /dev/dxg present"
else
  warn "/dev/dxg not present (expected only on WSL2 hosts with GPU passthrough)"
fi

echo ""
echo "Summary: ${PASS} ok, ${WARN} warn, ${FAIL} fail"
if [ "${FAIL}" -gt 0 ]; then
  exit 1
fi
exit 0
