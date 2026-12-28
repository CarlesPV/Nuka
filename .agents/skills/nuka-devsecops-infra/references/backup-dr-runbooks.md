# Backups (`restic`), Unattended TPM Boot, Monitoring, and 5 Runbooks

## `restic` 3-2-1 Backups (Zero Indefinite WORM)

- **Tool:** `restic` (`BSD-2-Clause`). Never use indefinite WORM locks (would violate RGPD Art. 17 erasure).
- **Atomic Snapshot Bundle:** Under the `RwLock` writer barrier, capture SQLCipher `Online Backup API` snapshot of `nuka_vault.db` + matching `vault_header.json` + all referenced `STREAM` (`NUKB`) blobs. (**Both `nuka_ephemeral.db*` AND `nuka_ephemeral.db.key`** are excluded.)
- **Retention & RPO:**
  - **Personal (F3):** Daily backup, **`14 days`** retention, **`RPO <= 24 h`**, best-effort availability.
  - **B2B SME (F4.0):** Hourly encrypted off-box replication, **`30 days`** retention, **`RPO <= 1 h`**.
- **Tombstone Replay:** `tombstones_ledger.enc` (`NUKT`) lives outside the snapshot dir (plus Recovery Kit copy and opaque Flutter mirror). Replay on every restore so Art. 17 deletions survive backup rollbacks.
- **DR Drill Target (`RTO < 30 min`):**
  - `0-5 min`: Detection and triage.
  - `5-15 min`: Boot spare node and pull latest `restic` snapshot.
  - `15-25 min`: `nuka-server admin restore-dr --max-epoch 128` + `NUKT` replay + `PRAGMA integrity_check`.
  - `25-30 min`: `dr-challenge`/`dr-ack` (`<= restored_epoch_id + 16`) and client reconnect.
- **B2B Hardware Resilience (F4.0 - mandatory for BOTH `Tier Launch` and `Tier Enterprise`):** RAID-1 NVMe + SMART alerts + warm/cold spare Mini-PC + NTP/`chrony` + physical UPS/SAI + hourly off-box `restic` (`30 d`).

## Unattended Boot: TPM 2.0 `systemd-pcrlock` + `fwupd` + `:8446`

- **Primary (Hub & Worker GPU, `Ubuntu Server 26.04 LTS`):** Seal master unlock secret with `systemd-creds encrypt --with-key=tpm2` paired with **`systemd-pcrlock`** and **`fwupd`** integration. Maintain tested recovery runbook for BIOS/kernel updates that shift PCRs.
- **Fallback 1:** Offline 24-word BIP-39 Recovery Kit.
- **Fallback 2 (B2B Optional, `BOOT_UNLOCK_MODE=REMOTE_ES256`):** Ephemeral TLS 1.3 socket on WireGuard **`TCP :8446`** emitting one 32 B CSPRNG nonce (`TTL <= 60 s`, 1 use). Authorized `OWNER` signs `SHA-256("nuka-boot-unlock-v1\0" || nonce_32B || u64_be(unix_ts_utc) || host_spki_sha256_32B || lp(tenant_id))` with `ES256` DER low-S. Server unseals DEK into RAM and immediately closes `:8446`.

## Observability (`:8445` OpenMetrics + `ntfy` Admin Alerts)

- **Endpoint:** `GET /healthz`, `GET /readyz` (exempt from RAM `503`), and `GET /metrics` (OpenMetrics, 0 PII) strictly on **`127.0.0.1:8445`**. Optional `otel` feature in F4.0.
- **Minimum `/metrics` Catalog (14 unified OpenMetrics):** `nuka_http_requests_total{route,status}`, `nuka_llm_inference_duration_seconds`, `nuka_llm_ttft_seconds`, `nuka_llm_tokens_total`, `nuka_sqlcipher_queue_depth`, `nuka_l3_queue_depth{status}` (incl. `UNKNOWN_EXTERNAL_OUTCOME`), `nuka_async_jobs_depth{status}` (incl. `DEAD_LETTER`), `nuka_worker_rss_bytes{worker}`, `nuka_gpu_vram_used_bytes`, `nuka_gpu_gateway_circuit_state`, `nuka_ram_available_bytes`, `nuka_crl_age_seconds`, `nuka_backup_last_success_timestamp_seconds`, `nuka_audit_chain_head_id`.
- **Self-Hosted `ntfy` Admin Alerts (`Apache-2.0`, public `ntfy.sh` banned):** Alert on `restic` failure, SMART degradation, NTP/`chrony` drift, upcoming CRL expiry (`crl_max_age_days`), `DEAD_LETTER` jobs, and `UNKNOWN_EXTERNAL_OUTCOME` actions.
- **Logs:** `RedactingJsonLayer` + `Redacted<T>`, `X-Trace-Id`, daily rotation max `30 days / 500 MB`.

## Summary of the 5 Mandatory Incident Runbooks

| Runbook | Trigger | Core Actions |
| :---: | :--- | :--- |
| **1** | Lost/stolen client device (incl. sole `OWNER`) | `POST /devices/{id}/revoke` or `nuka-server admin revoke-device --bip39-recovery`; `RwLock` write-lock, drop WSS `< 500 ms`, abort in-flight L3, rotate exposed `l3_broker_credentials`/OAuth tokens, bump `auth_epoch`, audit 0-PII. |
| **2** | Suspected BIP-39 Recovery Kit exposure | Generate new 24-word seed; verify disk `>= 1.25x vault + 2x max_blob + 512 MiB`; copy-to-temp `rekey`; `nuka-server admin reencrypt {start|resume}` (`REENCRYPT_ALL`); destroy/recreate `nuka_ephemeral.db`; retain prior `BLIND_INDEX_LOOKUP_ONLY` (`<= 3 yr`); purge reachable pre-compromise `restic` snapshots; emit `KEY_ROTATION` seal; re-pair clients; **trigger Runbook 5**. |
| **3** | `MCP_PIN_FAIL`, `ASI10`, or `UNKNOWN_EXTERNAL_OUTCOME` | (a) `nuka-server admin kill-switch` (`< 100 ms`), freeze 5 queue/action tables, kill MCP/workers/`llama-server`, clear orphan `0600` UDS sockets, rotate pack credentials, enter quarantine read-only. (b) Never auto-retry L3; verify external state via `external_idempotency_key` and sign `POST /api/v1/l3/actions/{action_id}/reconcile` (`EXECUTED` or `RECONCILED_NOT_EXECUTED`). |
| **4** | Actively exploited CRA vuln / CVE patch policy (F4.0) | Mandatory CRA timelines (all tiers): ENISA/CSIRT early warning **`< 24 h`**, technical notice **`< 72 h`**, final report **`< 14 d`** (10-yr tech file). OTA signed via TUF `2-of-3` YubiKeys (`< 30 s` rollback). Tier Launch (NBD): Crit-exploited `<= 72 h` mit. / `<= 7 d` OTA; Crit `<= 10 d`; High `<= 21 d`; Med `<= 45 d`. Tier Enterprise (MSP 24/7): Crit: `<= 48 h` mit., `<= 72 h` OTA if CRA-exploited / `<= 7 d` if not exploited; High `<= 14 d`; Med `<= 30 d`. |
| **5** | Personal data breach (RGPD Arts. 12.3/33/34, LOPDGDD) | Contain (Runbooks 1-3) and preserve `security_audit_logs` + `audit_epoch_seals`. Art. 34.3.a encryption exemption does **not** apply if BIP-39 leaked, on `BLIND_INDEX_LOOKUP_ONLY` offline dictionary risk, or integrity/availability breaches. Coordinate with `AUDITOR` (DPO): AEPD `<= 72 h` (Controller) or client notice (Processor); log in Art. 33.5 register (`>= 5 yr` retention); ARSOLP `<= 1 mo` (+2 mo max). |
