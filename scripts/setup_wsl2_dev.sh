#!/usr/bin/env bash
# scripts/setup_wsl2_dev.sh - Idempotent developer environment setup for Nuka v5.4.0 (WSL2 Ubuntu 26.04 LTS)
# Installs missing user-space tools only without requiring blind sudo escalation.
# Documents required system packages, AppArmor bwrap-userns-restrict profile, and systemd limits.
set -euo pipefail

echo "==> Nuka v5.4.0 WSL2 Ubuntu 26.04 LTS dev environment check"

# 1. User-space directories
mkdir -p "$HOME/.local/bin"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

# 2. Check and install user-space uv if missing
if ! command -v uv >/dev/null 2>&1; then
  echo "[INFO] uv not found. Install user-space uv with:"
  echo "       curl -LsSf https://astral.sh/uv/install.sh | sh"
else
  echo "[OK] uv: $(uv --version)"
fi

# 3. Check rustup / cargo toolchain
if ! command -v rustup >/dev/null 2>&1; then
  echo "[INFO] rustup not found. Install with:"
  echo "       curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
else
  echo "[OK] rustup: $(rustup --version | head -n 1)"
fi

# 4. Check cargo-deny / cargo-nextest / just / sccache / node
for tool in cargo-deny cargo-nextest cargo-llvm-cov just sccache node npm python3 openssl; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "[OK] $tool present: $(command -v "$tool")"
  else
    echo "[MISSING] $tool"
  fi
done

# 5. Document required apt packages (run manually with sudo)
cat <<'EOF'

==> Required system packages (run with sudo if missing):
    sudo apt-get update && sudo apt-get install -y \
      build-essential pkg-config cmake ninja-build \
      libssl-dev libsqlite3-dev qpdf bubblewrap \
      iproute2 util-linux openssl curl git jq

==> Required AppArmor profile for unprivileged bubblewrap / unshare -r -n on Ubuntu 24.04/26.04 LTS:
    Create /etc/apparmor.d/bwrap-userns-restrict:

      abi <abi/4.0>,
      include <tunables/global>

      profile bwrap /usr/bin/bwrap flags=(unconfined) {
        userns,
        include if exists <local/bwrap-userns-restrict>
      }

    Reload with:
      sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict

==> Required systemd service directives for nuka-server / prod-worker-gpu (cgroup v2 + mlock):
    [Service]
    Delegate=yes
    LimitMEMLOCK=64M
    LimitCORE=0
    UMask=0077

==> Recommended ~/.bashrc exports (keep Rust target cache on fast WSL2 ext4 and enable sccache):
    Add to ~/.bashrc so direct `cargo` commands (outside `just`) never recreate a multi-GB ./target/ on NTFS (/mnt/c/...):
      export CARGO_TARGET_DIR="$HOME/.cache/nuka-target"
      export RUSTC_WRAPPER="sccache"
      export CARGO_INCREMENTAL=0
    See docs/guides/dev_disk_and_build_hygiene.md for manual disk and VHDX maintenance steps.

==> Next steps:
    1. Sync Python environments with locked hashes:
         (cd tools && uv sync --locked)
         (cd evals && uv sync --locked --no-dev)
         for w in rag_ner_worker_py doc_ingest_worker_py media_batch_worker_py; do
           (cd "workers/$w" && uv sync --locked --no-dev)
         done
    2. Install Promptfoo offline dev dependencies (outside commercial SBOM):
         (cd evals && npm ci)
    3. Run Day-1 Spike probe against llama-server:
         bash scripts/spike_day1_llm.sh --dry-run
EOF
