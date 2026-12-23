# Android and Windows Security (Nuka v5.4.0)

Source of truth: `docs/03_Documento_de_Arquitectura.md` sections 2.1, 6.2, 6.3 and `docs/04_Ingenieria_Seguridad_y_QA.md` section 5.3.

## 1. Supported Client Targets

- **Android:** **Android 11+** minimum supported product version; **Android 12+** physical device for E2E verification.
- **Windows:** **Windows 11 `24H2+`** native Flutter desktop client ONLY (server backend is 100% Linux LTS). Signed with **`Win32 Authenticode`** starting F4.0 (MSIX optional).
- **iOS/macOS:** Not built in F0-F4.0 (enum placeholders only).

## 2. Hardware Key Storage & `ES256` DER *low-S* Normalization

| Platform | Key API | Attestation & Tier | Signature Normalization |
|---|---|---|---|
| Android 11+/12+ | `AndroidKeyStore` (`ECDSA P-256`, non-exportable) | X.509 Key Attestation with `setAttestationChallenge(SHA-256("nuka-attest-v1\0" \|\| ...))` verified offline against Google Hardware Attestation Root CA (`STRONGBOX` or `TEE`). | Normalize ASN.1 DER signature to canonical ***low-S*** (`s <= n/2`) before sending. |
| Windows 11 `24H2+` | CNG / TPM 2.0 (`NCryptCreatePersistedKey`, non-exportable) | Quote/certify PCP verified offline against packaged AMD/Intel/Infineon/Nuvoton/Microsoft EK/AIK Root CAs (`TPM2`). | CNG outputs **64-byte IEEE P1363 `(r \|\| s)`** -> convert to **ASN.1 DER** and normalize to ***low-S*** (`s <= n/2`). |

Any `SOFTWARE_AUDIT` or `REVOKED` device is strictly blocked from L3 approvals. `UNVERIFIED_OFFLINE` (valid X.509 chain, no fresh CRL) is permitted only in personal F0-F3 with `host_spki_confirmed = 1` and a visible `RF-26` warning; it is strictly blocked in F4.0 B2B (`sku-b2b-f40`).

## 3. Android Hardening & Flavors

- **`android:allowBackup="false"`** mandatory in `AndroidManifest.xml` (blocks ADB/cloud backup extraction).
- **`FLAG_SECURE`** mandatory on `Pendientes` (`approvals_inbox/`) and sensitive `Ajustes` subviews (pairing, audit, memory/export). Prevent screenshots and recents previews.
- **Biometric / PIN app lock** gating access to sensitive views and L3 signing.
- **Two distribution flavors:**
  - **`direct_mdm`:** Recommended for real-time L3 alerts; allows battery optimization exemption where MDM/user permits.
  - **`play_store`:** **MUST NOT** declare `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (Google Play policy compliance). Must include transparent UI notice documenting possible Doze/OEM push delays and recommending `direct_mdm` for real-time L3.
- **Android NDK r28+ 16 KB ELF alignment (`RLEG-13`):** Every `.so` inside the APK/AAB (`Silero VAD`, `libc++_shared.so`, `libonnxruntime.so`, Flutter engine, plugins) must pass `readelf -l` verifying every `LOAD` segment has **`Align = 0x4000` (16 KB)** for Android 15/16 compatibility.

## 4. Blind Push (`UnifiedPush` / `ntfy`)

- **100% `UnifiedPush` + self-hosted `ntfy`** (`Apache-2.0`, `TCP :2586` TLS private CA, `0 EUR/mes`). **Zero `fcm_blind`**.
- **Opaque payload only:**
  `{"v":1,"type":"wake","event_class":"l3","wake_id":"wk_01JFX9K2M4Z8Q","ts":"...","nonce":"<16B_b64>"}`
  No PII, no `TERCEROS` leak, and **no `act_eph_` / `act_vlt_` prefix**.
- Supported `event_class`: `"l3"`, `"l3_inquiry"`, `"dr_recovery"`.
- Client must enforce dedup/rate-limiting (anti-*wake-storm*), validate `push_endpoint_enc` against the user's own `ntfy` server allowlist, and fetch full canonical arguments over authenticated WSS/HTTPS upon waking.
