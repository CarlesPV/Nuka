# Linux Kernel Sandboxing, WSL2 Setup, and WireGuard mTLS

Backend execution is **100% Linux LTS** (`Ubuntu Server 26.04 LTS` prod, compatible `24.04 LTS`/`Debian 13`; WSL2 `Ubuntu 26.04 LTS` dev on ext4 native filesystem). Windows 11 `24H2+` hosts only the native Flutter desktop client (plus optional native Vulkan `llama-server` on `dev-laptop-8845hs`).

## WSL2 `Ubuntu 26.04 LTS` Dev Requirements

- **Storage:** `>= 80-100 GB` free NVMe on ext4 native (always run `cargo-fuzz` and Rust builds on ext4, not `/mnt/c/`).
- **Packages:** `build-essential`, `pkg-config`, `perl`, `nasm`, `bubblewrap`, `iproute2`, `util-linux`, `restic >= 0.20.0`, `sccache`, `uv 0.14.0` (`Python 3.14.x` default, `>=3.13,<3.15` workers/tools; avoid `3.15`), `just`, `gitleaks`, `syft`, `trivy`, `openapi-diff`, `Node.js 26 LTS/npm`, `Flutter SDK 3.50.4` (`Dart 3.14.4`).
- **Toolchains:** `rustup` stable `1.100.1` + `nightly-2026-12-01` (for `cargo-fuzz`), `cargo-deny >= 0.22.3`, `cargo-nextest >= 0.9.154`, `cargo-llvm-cov >= 0.9.4`, `cargo-audit`, `cargo-mutants` (F1D).
- **Laptop `dev-laptop-8845hs` Vulkan Exception:** WSL2 uses `networkingMode=mirrored` to reach Windows `llama-server` on `127.0.0.1:8080`. Protect `--api-key-file` with explicit NTFS ACL: `icacls <path> /inheritance:r /grant:r "%USERNAME%:(R)"`.
- **Red-Team Kernel Air-Gap:** `scripts/run_redteam_wsl_airgap.sh` runs inside `unshare -r -n` (loopback `lo` + CUDA `/dev/dxg`, zero Admin, zero internet/DNS).

## Bubblewrap + AppArmor + `seccomp` (Zero Network from F1B)

All 3 Python workers, `whisper.cpp`, `nuka-tts-worker`, and Class A MCP (`bin/mcp/`) run with **zero kernel sockets** from F1B:

```bash
bwrap --unshare-all --unshare-net --die-with-parent \
      --new-session --clearenv --cap-drop ALL ...
```

- **AppArmor Profile (`/etc/apparmor.d/bwrap-userns-restrict`):** Ubuntu 26.04 LTS (Kernel 7.0) enforces the stricter `bwrap-userns-restrict` / `unpriv_bwrap` child profile which can block nested namespaces or `apply-seccomp`. Configure a local override permitting `bwrap` + `seccomp` + `unshare -r -n` while keeping global `kernel.apparmor_restrict_unprivileged_userns = 1` intact. Validate with `unshare -r -n true` and a real `bwrap` + `seccomp` smoke test.
- **`seccomp` Denylist:** Blocks `socket`, `connect`, `io_uring_setup`, `ptrace`, `bpf`, and `userfaultfd`.
- **Environment Hygiene:** `PYTHONDONTWRITEBYTECODE=1`, `HF_HUB_OFFLINE=1`. IPC tokens delivered only via `0600` file (`--api-key-file`), pipe, or `stdin` (never `argv` or `env`).
- **Limits:** `RLIMIT_CORE = 0`, `RLIMIT_NOFILE` capped, `RLIMIT_FSIZE = 0` (exempt only `doc_ingest_worker_py` using bounded `tmpfs`), `stdout <= 2 MiB`.
- **`llama-server` Router Isolation:** Pass a `0500` read-only empty directory via `--slot-save-path` (enables HTTP `200` `action=erase` while failing `action=save` closed). Isolate `llama-server` in a dedicated loopback/network namespace because its spawned child model process listens on an ephemeral localhost port without inheriting `--api-key-file`.

## `systemd` Unit and Exact cgroup v2 Worker Limits

`nuka-server.service` declares:
- `Delegate=yes` (delegated cgroup v2 subtree for child isolation)
- `LimitMEMLOCK=64M` (for `mlock` on master keys, DEKs, and decrypted buffers)
- `LimitCORE=0` (`RLIMIT_CORE = 0`)

| Worker / Process | `MemoryMax` | `TasksMax` | Extra Constraints |
| :--- | :--- | :--- | :--- |
| `rag_ner_worker_py` | `4.5G` | `64` | CPU-only ONNX, lazy-load (`dev-*` & `prod-hub-linux`), UDS `nuka-rag-ner.sock` |
| `doc_ingest_worker_py` | `4G` | `64` | Only `dev-*` & `prod-worker-gpu` (0 on Hub); `max_tasks_per_child = 1` B2B; `tmpfs 4G` |
| `media_batch_worker_py` | `2.5G` | `32` | Ephemeral `stdio`/pipe, `diarization_enabled = 0` default, `ndarray.fill(0)` + `exit()` |
| `nuka-tts-worker` | `1.5G` | `32` | UDS `nuka-tts.sock`, idle TTL `5 min`, only `ort` crate, `0 reqwest` |
| MCP Class A (`bin/mcp/`) | `256M` | `16` | `stdio_sandboxed`, `RLIMIT_FSIZE=0`, `stdout <= 2 MiB`, JCS triple pinning |

## `prod-worker-gpu` Ephemeral Storage (`tmpfs` + Swap)

- **Bounded `tmpfs`:** `size=4G,noexec,nosuid,nodev` (concurrency max `1` dev job / `2` B2B jobs, `<= 500 MB`/file).
- **Encrypted Ephemeral Swap:** Configured via `/etc/crypttab` using `/dev/urandom` per boot so swapped pages are unrecoverable after reboot.
- **`prod-hub-linux` Disk Encryption:** Full-disk LUKS2 including swap and `/tmp`; zero plaintext temp files in `/tmp`.

## WireGuard and `prod-hybrid` `:8444` mTLS

- **Overlay Network:** WireGuard (`PersistentKeepalive = 25`, MTU `1280`/`1420`, split-tunnel policy documented) / Headscale. (Tailscale Free allowed in F1B-F2 dev; SaaS opt-in only in F3+.) Zero public ports exposed.
- **TLS 1.3 & Pinning:** Private CA with `IP:` SAN + primary/backup SPKI pinning in Flutter (rotatable without QR re-pairing).
- **GPU Gateway (`bins/nuka-gpu-gateway`, `TCP :8444`):** Bound exclusively to the WireGuard interface of `prod-worker-gpu`. Requires **WireGuard + TLS 1.3 mTLS + SPKI pinning + rotatable CSPRNG Bearer token**. Operates **`zero-vault-key-at-rest`** (`0 bip39`, `0 ort`, `mlock`, holds only its node mTLS identity).
