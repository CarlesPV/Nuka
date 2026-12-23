---
name: nuka-devsecops-infra
description: >-
  Operates Nuka v5.4.0 Linux LTS infrastructure, WSL2 Ubuntu 26.04 LTS dev
  environments, 4-tier CI/CD (GitHub Actions + justfile), AppArmor/bwrap/seccomp
  and cgroup v2 sandboxing, WireGuard mTLS networking, restic 3-2-1 backups,
  TPM 2.0 pcrlock boot, OpenMetrics monitoring, and the 5 incident runbooks.
  Use when configuring CI workflows, systemd units, sandboxes, backup/DR
  procedures, cargo-deny/SBOM pipelines, or deployment runbooks.
---

# Nuka DevSecOps and Infrastructure (`nuka-devsecops-infra`)

Owns build/CI automation, Linux kernel sandboxing (`Ubuntu Server 26.04 LTS` prod / WSL2 `Ubuntu 26.04 LTS` dev), backup/DR, observability, and operational runbooks for Nuka v5.4.0.

## Scope and Boundaries

- **Owns:** 4-tier CI (`ubuntu:26.04` GH Actions, `ci-pre-push`, `ci-nightly`, `ci-device-e2e`), `justfile`, `cargo-deny >= 0.22.3`, CycloneDX SBOMs, WSL2/Ubuntu `bwrap`+AppArmor+`seccomp`+cgroup v2, `systemd` (`Delegate=yes`, `LimitMEMLOCK=64M`, `systemd-pcrlock`+`fwupd`), `tmpfs`/swap encryption, WireGuard/`:8444` mTLS, `restic`, OpenMetrics `:8445` + `ntfy` alerts, and Runbooks 1-5.
- **Does NOT own:** Rust business logic or API/L3 contracts (`nuka-rust-core`), HKDF/SQLCipher DDL/rekey crypto (`nuka-crypto-storage`), license policy interpretation (`nuka-compliance-licensing`), test authorship (`nuka-qa-testing`), or adversarial AI harness logic (`nuka-ai-redteam-evals`).

## Mandatory Workflow

1. **Enforce 100% Linux Backend CI:** Follow [ci-4-tiers.md](./references/ci-4-tiers.md) for digest-pinned `ubuntu:26.04`, full commit SHA GitHub Actions, per-crate/SKU `cargo-deny` (flags **before** `check`), real SQLCipher in PR/merge, and CycloneDX SBOMs.
2. **Harden Kernel Sandboxes & Hosts:** Apply [linux-sandbox-and-wsl2.md](./references/linux-sandbox-and-wsl2.md) for `/etc/apparmor.d/bwrap-userns-restrict`, `seccomp` denylist, per-worker cgroup v2 `MemoryMax`/`TasksMax`, `LimitMEMLOCK=64M`, `RLIMIT_CORE=0`, `RLIMIT_FSIZE=0`, `tmpfs 4G` + `/dev/urandom` swap, and WireGuard `:8444` mTLS.
3. **Verify Local WSL2 Environment:** Run [verify_env_wsl2.sh](./scripts/verify_env_wsl2.sh) inside WSL2/Ubuntu as a read-only diagnostic before Spike Day 1 or sandbox testing.
4. **Configure Backups, Boot & Runbooks:** Follow [backup-dr-runbooks.md](./references/backup-dr-runbooks.md) for `restic` 3-2-1 (`14 d` / `30 d`, zero indefinite WORM), TPM 2.0 `systemd-pcrlock` + `fwupd`, `:8446 REMOTE_ES256`, `:8445 /metrics`, `ntfy` alerts, and Runbooks 1-5.
5. **Hand Off to Gates 3-5:** Never self-approve security or compliance changes. Route workflows, unit files, and runbooks through `nuka-cybersecurity`, `nuka-compliance-licensing`, and `nuka-code-docs`.

## Reference Guides and Scripts

- [ci-4-tiers.md](./references/ci-4-tiers.md): 4-tier CI architecture, GH Actions `ubuntu:26.04` digest + SHA pinning, `just ci-pre-push`/`ci-nightly`/`ci-device-e2e`, `cargo-deny >= 0.22.3`, and CycloneDX SBOM commands.
- [linux-sandbox-and-wsl2.md](./references/linux-sandbox-and-wsl2.md): WSL2/Ubuntu 26.04 LTS setup, AppArmor `bwrap`, `seccomp` denylist, cgroup v2 worker limits, `tmpfs` + encrypted swap, WireGuard `PersistentKeepalive=25`, and `:8444` mTLS.
- [backup-dr-runbooks.md](./references/backup-dr-runbooks.md): `restic` 3-2-1 (`14 d`/`30 d`), `RPO`/`RTO < 30 min`, TPM 2.0 `systemd-pcrlock` + `fwupd` + `:8446`, OpenMetrics `:8445` + `ntfy`, and all 5 incident runbooks.
- [verify_env_wsl2.sh](./scripts/verify_env_wsl2.sh): Read-only bash diagnostic checking kernel, `bwrap`, AppArmor profile, cgroup v2, `unshare`, `rustup`/`cargo`, `uv`, `just`, and `sccache`.

## Verification Checklist

- [ ] Backend CI runs 100% on Linux `ubuntu:26.04` digest with full-SHA pinned actions; zero secrets in `.env` or repo.
- [ ] `cargo deny --manifest-path <p> [--no-default-features --features <f>] check` places all flags **before** `check`.
- [ ] `/etc/apparmor.d/bwrap-userns-restrict` preserves global `kernel.apparmor_restrict_unprivileged_userns = 1`.
- [ ] `systemd` unit sets `Delegate=yes`, `LimitMEMLOCK=64M`, and exact per-worker cgroup v2 `MemoryMax`/`TasksMax`.
- [ ] `prod-worker-gpu` mounts `tmpfs size=4G,noexec,nosuid,nodev` + `crypttab` `/dev/urandom` swap (`zero-vault-key-at-rest`).
- [ ] Zero indefinite WORM backups; `restic` enforces `14 d` personal / `30 d` B2B + `NUKT` tombstone replay.
- [ ] `:8445` (`/healthz`, `/readyz`, `/metrics`) bound strictly to `127.0.0.1`; public `ntfy.sh` never used.
