PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA user_version = 1;

-- 1. Tenants (active_key_version for new writes; key_version encrypts display_name_enc; crypto epochs + legal/CRL flags)
CREATE TABLE tenants (
    id TEXT PRIMARY KEY,
    display_name_enc BLOB NOT NULL,
    default_language TEXT NOT NULL DEFAULT 'es' CHECK (length(default_language) = 2 AND default_language GLOB '[a-z][a-z]'),
    diarization_enabled INTEGER NOT NULL DEFAULT 0 CHECK (diarization_enabled IN (0,1)),
    crl_max_age_days INTEGER NOT NULL DEFAULT 30 CHECK (crl_max_age_days BETWEEN 1 AND 180),
    crl_policy_sig_es256 BLOB,
    active_key_version INTEGER NOT NULL DEFAULT 1,
    auth_epoch INTEGER NOT NULL DEFAULT 1,
    audit_key_epoch INTEGER NOT NULL DEFAULT 1,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    CHECK (crl_max_age_days <= 30 OR crl_policy_sig_es256 IS NOT NULL)
);

-- 2. Users and RBAC roles (multi-OWNER: min 1; UNIQUE(tenant_id, id) enables anti-cross-tenant composite FKs)
CREATE TABLE users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    username_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    display_name_enc BLOB NOT NULL,
    role TEXT NOT NULL DEFAULT 'OWNER' CHECK (role IN ('OWNER','ADMIN','MEMBER','AUDITOR')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, username_hmac, blind_key_version)
);

-- Prevent demoting, deactivating, or deleting the last active OWNER of an existing tenant
CREATE TRIGGER trg_users_keep_last_owner_update
BEFORE UPDATE ON users
WHEN OLD.role = 'OWNER' AND OLD.active = 1
  AND (NEW.role != 'OWNER' OR NEW.active = 0)
  AND (
      SELECT COUNT(*) FROM users
      WHERE tenant_id = OLD.tenant_id AND role = 'OWNER' AND active = 1 AND id != OLD.id
  ) = 0
BEGIN
    SELECT RAISE(ABORT, 'users_must_keep_at_least_one_active_owner');
END;

CREATE TRIGGER trg_users_keep_last_owner_delete
BEFORE DELETE ON users
WHEN OLD.role = 'OWNER' AND OLD.active = 1
  AND EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id)
  AND (
      SELECT COUNT(*) FROM users
      WHERE tenant_id = OLD.tenant_id AND role = 'OWNER' AND active = 1 AND id != OLD.id
  ) = 0
BEGIN
    SELECT RAISE(ABORT, 'users_must_keep_at_least_one_active_owner');
END;

-- 3. Per-tenant key rotation (wrapped_dek_enc encrypted with app_aead_kek + AAD "nuka-dek-wrap-v1\0"; LOOKUP_ONLY requires expires_at)
CREATE TABLE tenant_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_version INTEGER NOT NULL,
    key_purpose TEXT NOT NULL DEFAULT 'AEAD_DEK'
        CHECK (key_purpose IN ('AEAD_DEK','BLIND_INDEX_ACTIVE','BLIND_INDEX_LOOKUP_ONLY')),
    wrapped_dek_enc BLOB NOT NULL,
    kdf_params_json TEXT NOT NULL CHECK (json_valid(kdf_params_json)),
    expires_at TEXT,
    created_at TEXT NOT NULL,
    retired_at TEXT,
    CHECK (key_purpose != 'BLIND_INDEX_LOOKUP_ONLY' OR expires_at IS NOT NULL),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    PRIMARY KEY (tenant_id, key_version, key_purpose)
);

-- 4. Paired devices (ES256 DER low-S hardware + QR PoP + SAS + OTA CRL; Apple enums reserved gated off in F0-F4.0)
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    device_name_enc BLOB NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('android','windows','linux','wyoming','ios','macos')),
    pairing_state TEXT NOT NULL DEFAULT 'PENDING_SAS_CONFIRMATION'
        CHECK (pairing_state IN ('PENDING_SAS_CONFIRMATION','ACTIVE','REVOKED')),
    signing_alg TEXT NOT NULL DEFAULT 'ES256_DER_LOW_S' CHECK (signing_alg IN ('ES256_DER_LOW_S','NONE_LAN_SATELLITE')),
    device_pubkey_spki BLOB,
    hardware_attestation_tier TEXT NOT NULL DEFAULT 'SOFTWARE_AUDIT'
        CHECK (hardware_attestation_tier IN ('STRONGBOX','TEE','TPM2','APPLE_APP_ATTEST','SECURE_ENCLAVE','SOFTWARE_AUDIT')),
    crl_verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED_OFFLINE'
        CHECK (crl_verification_status IN ('VERIFIED_OFFLINE_CRL','UNVERIFIED_OFFLINE','REVOKED')),
    host_spki_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (host_spki_confirmed IN (0,1)),
    push_provider TEXT CHECK (push_provider IS NULL OR push_provider IN ('unifiedpush_ntfy','apns_blind')),
    push_endpoint_enc BLOB,
    key_version INTEGER NOT NULL DEFAULT 1,
    last_seen_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, id),
    CHECK ((platform = 'wyoming' AND signing_alg = 'NONE_LAN_SATELLITE' AND hardware_attestation_tier = 'SOFTWARE_AUDIT')
        OR (platform != 'wyoming' AND signing_alg = 'ES256_DER_LOW_S' AND device_pubkey_spki IS NOT NULL)),
    CHECK (hardware_attestation_tier != 'SOFTWARE_AUDIT' OR crl_verification_status != 'VERIFIED_OFFLINE_CRL'),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- 5. Sessions and refresh tokens (rotation by new row preserving prior; bound to tenant_id and auth_epoch)
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    auth_epoch INTEGER NOT NULL DEFAULT 1,
    token_family_id TEXT NOT NULL,
    refresh_token_hash BLOB NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    rotated_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, id) ON DELETE CASCADE
);

-- 6. Own conversations (PERSONAL/INTERNAL/CONFIDENTIAL; TERCEROS goes to ephemeral; CONFIDENTIAL => is_tainted=1; monotonic taint)
CREATE TABLE conversations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    parent_conversation_id TEXT,
    data_classification TEXT NOT NULL DEFAULT 'PERSONAL'
        CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    title_enc BLOB,
    language TEXT NOT NULL DEFAULT 'es' CHECK (length(language) = 2 AND language GLOB '[a-z][a-z]'),
    compacted_summary_enc BLOB,
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, user_id, id),
    CHECK (updated_at >= created_at),
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id, parent_conversation_id) REFERENCES conversations(tenant_id, user_id, id) ON DELETE NO ACTION
);

CREATE TRIGGER trg_conversations_no_taint_downgrade
BEFORE UPDATE ON conversations
WHEN OLD.is_tainted = 1 AND NEW.is_tainted = 0
BEGIN
    SELECT RAISE(ABORT, 'conversations_taint_monotonic_no_downgrade');
END;

-- 7. Own messages (anti-cross-tenant composite FK; CONFIDENTIAL => is_tainted=1; spillover_state requires system_marker + tainted)
CREATE TABLE messages (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user','assistant','tool','system_marker')),
    spillover_state TEXT CHECK (spillover_state IS NULL OR spillover_state IN ('PENDING','COMMITTED','ABORTED_CRASH')),
    data_classification TEXT NOT NULL DEFAULT 'PERSONAL'
        CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    content_enc BLOB NOT NULL,
    model_used TEXT,
    created_at TEXT NOT NULL,
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    CHECK (data_classification = 'CONFIDENTIAL' OR is_tainted = 0 OR role = 'system_marker'),
    CHECK (spillover_state IS NULL OR (role = 'system_marker' AND is_tainted = 1)),
    FOREIGN KEY (tenant_id, conversation_id) REFERENCES conversations(tenant_id, id) ON DELETE CASCADE
);

CREATE TRIGGER trg_messages_no_taint_downgrade
BEFORE UPDATE ON messages
WHEN OLD.is_tainted = 1 AND NEW.is_tainted = 0
BEGIN
    SELECT RAISE(ABORT, 'messages_taint_monotonic_no_downgrade');
END;

-- 8. Selective personal memory with strict quarantine (Layer 2 - 0% TAINTED, no REAL, intra-user FK)
CREATE TABLE user_profile_memories (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('preference','routine','contact','project','style')),
    data_classification TEXT NOT NULL DEFAULT 'PERSONAL'
        CHECK (data_classification IN ('PERSONAL','INTERNAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted = 0),
    key_version INTEGER NOT NULL DEFAULT 1,
    fact_summary_enc BLOB NOT NULL,
    confidence_bps INTEGER NOT NULL DEFAULT 8500 CHECK (confidence_bps BETWEEN 0 AND 10000),
    source_conversation_id TEXT,
    user_verified INTEGER NOT NULL DEFAULT 0 CHECK (user_verified IN (0,1)),
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id, source_conversation_id) REFERENCES conversations(tenant_id, user_id, id) ON DELETE NO ACTION
);

-- 9. Own documents inventory (namespaces 'personal'/'trabajo'; 6-col UNIQUE prevents classification/taint downgrade in chunks)
CREATE TABLE documents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    namespace TEXT NOT NULL CHECK (namespace IN ('personal','trabajo')),
    data_classification TEXT NOT NULL CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    source_module TEXT NOT NULL,
    subject_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    filename_enc BLOB NOT NULL,
    blob_path_enc BLOB,
    sha256_hash TEXT NOT NULL,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, id, owner_user_id, namespace, data_classification, is_tainted),
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE TRIGGER trg_documents_no_taint_downgrade
BEFORE UPDATE ON documents
WHEN OLD.is_tainted = 1 AND NEW.is_tainted = 0
BEGIN
    SELECT RAISE(ABORT, 'documents_taint_monotonic_no_downgrade');
END;

CREATE TRIGGER trg_documents_no_classification_downgrade
BEFORE UPDATE ON documents
WHEN (OLD.data_classification = 'CONFIDENTIAL' AND NEW.data_classification != 'CONFIDENTIAL')
  OR (OLD.data_classification = 'INTERNAL' AND NEW.data_classification = 'PERSONAL')
BEGIN
    SELECT RAISE(ABORT, 'documents_classification_no_downgrade');
END;

-- 10. Own RAG chunks + encrypted virtual tables (6-col composite FK including is_tainted + citation metadata)
CREATE TABLE rag_chunks_meta (
    rowid_id INTEGER PRIMARY KEY AUTOINCREMENT,
    chunk_id TEXT NOT NULL UNIQUE,
    document_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    namespace TEXT NOT NULL CHECK (namespace IN ('personal','trabajo')),
    data_classification TEXT NOT NULL CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    key_version INTEGER NOT NULL DEFAULT 1,
    chunk_index INTEGER NOT NULL,
    page_number INTEGER,
    section_path_enc BLOB,
    char_start INTEGER,
    char_end INTEGER,
    content_enc BLOB NOT NULL,
    embedding_model TEXT NOT NULL DEFAULT 'qwen3-embedding-0.6b-mrl768-int8',
    embedding_model_version TEXT NOT NULL DEFAULT 'v1',
    expires_at TEXT,
    created_at TEXT NOT NULL,
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, document_id, owner_user_id, namespace, data_classification, is_tainted)
        REFERENCES documents(tenant_id, id, owner_user_id, namespace, data_classification, is_tainted)
        ON DELETE CASCADE ON UPDATE CASCADE
);

-- 3 PARTITION KEYs verified in Day-1 Spike: tenant_id, namespace, owner_user_id
CREATE VIRTUAL TABLE vec_rag_chunks USING vec0(
    rowid_id INTEGER PRIMARY KEY,
    tenant_id TEXT PARTITION KEY,
    namespace TEXT PARTITION KEY,
    owner_user_id TEXT PARTITION KEY,
    embedding INT8[768] DISTANCE_METRIC=cosine
);

CREATE VIRTUAL TABLE fts_rag_chunks USING fts5(
    chunk_id UNINDEXED,
    tenant_id UNINDEXED,
    owner_user_id UNINDEXED,
    namespace UNINDEXED,
    tokens,
    tokenize = 'unicode61 remove_diacritics 2'
);
INSERT INTO fts_rag_chunks(fts_rag_chunks, rank) VALUES('secure-delete', 1);

-- Allows only monotonic cascade of is_tainted (0->1) and/or data_classification upgrade from documents
CREATE TRIGGER trg_rag_chunks_no_update
BEFORE UPDATE ON rag_chunks_meta
WHEN NOT (
    (
        (OLD.is_tainted = 0 AND NEW.is_tainted = 1)
        OR (OLD.is_tainted = NEW.is_tainted)
    )
    AND (
        (OLD.data_classification = NEW.data_classification)
        OR (OLD.data_classification = 'PERSONAL' AND NEW.data_classification IN ('INTERNAL','CONFIDENTIAL'))
        OR (OLD.data_classification = 'INTERNAL' AND NEW.data_classification = 'CONFIDENTIAL')
    )
    AND (OLD.is_tainted != NEW.is_tainted OR OLD.data_classification != NEW.data_classification)
    AND OLD.rowid_id = NEW.rowid_id AND OLD.chunk_id = NEW.chunk_id
    AND OLD.document_id = NEW.document_id AND OLD.tenant_id = NEW.tenant_id
    AND OLD.owner_user_id = NEW.owner_user_id AND OLD.namespace = NEW.namespace
    AND OLD.key_version = NEW.key_version
    AND OLD.chunk_index = NEW.chunk_index
    AND COALESCE(OLD.page_number, -1) = COALESCE(NEW.page_number, -1)
    AND COALESCE(OLD.section_path_enc, X'') = COALESCE(NEW.section_path_enc, X'')
    AND COALESCE(OLD.char_start, -1) = COALESCE(NEW.char_start, -1)
    AND COALESCE(OLD.char_end, -1) = COALESCE(NEW.char_end, -1)
    AND OLD.content_enc = NEW.content_enc
    AND OLD.embedding_model = NEW.embedding_model
    AND OLD.embedding_model_version = NEW.embedding_model_version
    AND COALESCE(OLD.expires_at, '') = COALESCE(NEW.expires_at, '')
    AND OLD.created_at = NEW.created_at
)
BEGIN
    SELECT RAISE(ABORT, 'rag_chunks_meta_immutable_use_delete_insert');
END;

CREATE TRIGGER trg_rag_chunks_after_delete
AFTER DELETE ON rag_chunks_meta
BEGIN
    DELETE FROM vec_rag_chunks WHERE rowid_id = OLD.rowid_id;
    DELETE FROM fts_rag_chunks WHERE rowid = OLD.rowid_id;
END;

-- 11. Dual MCP pack registry (ADR-010: Class A stdio_sandboxed + Class B streamable_http_broker)
CREATE TABLE mcp_servers_registry (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    pack_name TEXT NOT NULL,
    capability_type TEXT NOT NULL,
    semver TEXT NOT NULL,
    transport TEXT NOT NULL CHECK (transport IN ('stdio_sandboxed','streamable_http_broker')),
    endpoint_or_cmd_enc BLOB NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    server_capabilities_sha256 TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    sandbox_profile_json TEXT NOT NULL CHECK (json_valid(sandbox_profile_json)),
    tools_policy_json TEXT NOT NULL CHECK (json_valid(tools_policy_json)),
    key_version INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    updated_at TEXT NOT NULL
);

-- 12. Context rules, autonomy policies, and digital disconnection (LOPDGDD Art. 88)
CREATE TABLE user_context_rules (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    capability_scope TEXT NOT NULL,
    target_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    target_label_enc BLOB,
    preferred_tone TEXT NOT NULL DEFAULT 'conciso',
    custom_instructions_enc BLOB NOT NULL,
    quiet_hours_json TEXT CHECK (quiet_hours_json IS NULL OR json_valid(quiet_hours_json)),
    max_autonomy_level TEXT NOT NULL DEFAULT 'L1' CHECK (max_autonomy_level IN ('L0','L1','L2','L3')),
    key_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- 13. Meeting transparency and legal basis records (NO FK to tenants and NO ON DELETE CASCADE: 3-yr LOPDGDD Art. 78 retention)
CREATE TABLE meeting_consent_records (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id_snapshot TEXT NOT NULL,
    owner_is_active_participant INTEGER NOT NULL CHECK (owner_is_active_participant = 1),
    legal_basis TEXT NOT NULL CHECK (legal_basis IN ('CONSENT','CONTRACT','LEGITIMATE_INTEREST')),
    consent_mode TEXT NOT NULL DEFAULT 'EXPLICIT_OPT_IN' CHECK (consent_mode IN ('EXPLICIT_OPT_IN','LEGITIMATE_INTEREST_DPIA')),
    diarization_applied INTEGER NOT NULL DEFAULT 0 CHECK (diarization_applied IN (0,1)),
    notice_version TEXT NOT NULL,
    participant_hmacs_json TEXT NOT NULL CHECK (json_valid(participant_hmacs_json)),
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    dpia_reference_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    CHECK (expires_at > recorded_at)
);

-- 14. Own L3 / INQUIRY approval queue (prefix 'act_vlt_*'; opaque wake_id; INQUIRY separate from decision; lease + reconcile)
CREATE TABLE action_message_queue (
    id TEXT PRIMARY KEY,
    wake_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    conversation_id TEXT,
    data_classification TEXT NOT NULL CHECK (data_classification IN ('PERSONAL','INTERNAL','CONFIDENTIAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted IN (0,1)),
    source_module TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('L0','L1','L2','L3')),
    sender_or_target_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    sender_or_target_enc BLOB NOT NULL,
    target_ascii_punycode TEXT NOT NULL,
    detected_language TEXT NOT NULL CHECK ((length(detected_language) = 2 AND detected_language GLOB '[a-z][a-z]') OR detected_language = 'und'),
    tool_name TEXT NOT NULL,
    original_canonical_args_sha256 TEXT NOT NULL,
    effective_canonical_args_sha256 TEXT,
    canonical_args_enc BLOB NOT NULL,
    editable_fields_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(editable_fields_json) AND json_type(editable_fields_json) = 'object'),
    payload_input_enc BLOB NOT NULL,
    proposed_action_enc BLOB,
    ai_inquiry_enc BLOB,
    inquiry_response_enc BLOB,
    inquiry_response_sig_es256 BLOB,
    inquiry_answered_at TEXT,
    challenge_nonce BLOB NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('PENDING_REVIEW','WAITING_DATA','EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED','REJECTED','EXPIRED')),
    decision TEXT CHECK (decision IS NULL OR decision IN ('APPROVE','APPROVE_EDITED','REJECT')),
    approved_by_device_id_snapshot TEXT,
    signed_resolution_jcs_enc BLOB,
    approval_signature_es256 BLOB,
    client_timestamp TEXT,
    execution_lease_id TEXT,
    execution_started_at TEXT,
    external_idempotency_key TEXT,
    reconciled_by_device_id_snapshot TEXT,
    reconciled_at TEXT,
    reconciled_outcome TEXT CHECK (reconciled_outcome IS NULL OR reconciled_outcome IN ('CONFIRMED_EXECUTED','CONFIRMED_NOT_EXECUTED')),
    reconcile_signature_es256 BLOB,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE (tenant_id, external_idempotency_key),
    CHECK (data_classification != 'CONFIDENTIAL' OR is_tainted = 1),
    CHECK (tool_name != 'llm.escalate_cloud_byo' OR (risk_level = 'L3' AND is_tainted = 0 AND data_classification IN ('PERSONAL','INTERNAL') AND detected_language IN ('es','en'))),
    CHECK (status != 'WAITING_DATA' OR ai_inquiry_enc IS NOT NULL),
    CHECK ((inquiry_response_enc IS NULL AND inquiry_response_sig_es256 IS NULL AND inquiry_answered_at IS NULL)
        OR (inquiry_response_enc IS NOT NULL AND inquiry_response_sig_es256 IS NOT NULL AND inquiry_answered_at IS NOT NULL)),
    CHECK (status NOT IN ('PENDING_REVIEW','WAITING_DATA') OR decision IS NULL),
    CHECK (status NOT IN ('EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED') OR decision IN ('APPROVE','APPROVE_EDITED')),
    CHECK (status != 'REJECTED' OR decision = 'REJECT'),
    CHECK (status NOT IN ('EXECUTING_L3','UNKNOWN_EXTERNAL_OUTCOME') OR (execution_lease_id IS NOT NULL AND execution_started_at IS NOT NULL)),
    CHECK (status NOT IN ('EXECUTING_L3','EXECUTED','UNKNOWN_EXTERNAL_OUTCOME','RECONCILED_NOT_EXECUTED','REJECTED') OR (
        decision IS NOT NULL AND effective_canonical_args_sha256 IS NOT NULL AND
        approved_by_device_id_snapshot IS NOT NULL AND signed_resolution_jcs_enc IS NOT NULL AND
        approval_signature_es256 IS NOT NULL AND client_timestamp IS NOT NULL
    )),
    CHECK ((reconciled_outcome IS NULL AND reconciled_by_device_id_snapshot IS NULL AND reconciled_at IS NULL AND reconcile_signature_es256 IS NULL)
        OR (reconciled_outcome IS NOT NULL AND reconciled_by_device_id_snapshot IS NOT NULL AND reconciled_at IS NOT NULL AND reconcile_signature_es256 IS NOT NULL)),
    CHECK (status != 'RECONCILED_NOT_EXECUTED' OR reconciled_outcome = 'CONFIRMED_NOT_EXECUTED'),
    CHECK (reconciled_outcome IS NULL
        OR (reconciled_outcome = 'CONFIRMED_NOT_EXECUTED' AND status = 'RECONCILED_NOT_EXECUTED')
        OR (reconciled_outcome = 'CONFIRMED_EXECUTED' AND status = 'EXECUTED')),
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, owner_user_id, conversation_id) REFERENCES conversations(tenant_id, user_id, id) ON DELETE NO ACTION
);

CREATE TRIGGER trg_action_queue_no_taint_downgrade
BEFORE UPDATE ON action_message_queue
WHEN OLD.is_tainted = 1 AND NEW.is_tainted = 0
BEGIN
    SELECT RAISE(ABORT, 'action_message_queue_taint_monotonic_no_downgrade');
END;

CREATE TRIGGER trg_action_queue_reconcile_from_unknown
BEFORE UPDATE ON action_message_queue
WHEN OLD.status = 'UNKNOWN_EXTERNAL_OUTCOME' AND NOT (
    NEW.status = 'UNKNOWN_EXTERNAL_OUTCOME'
    OR (NEW.status = 'EXECUTED' AND NEW.reconciled_outcome IS 'CONFIRMED_EXECUTED')
    OR (NEW.status = 'RECONCILED_NOT_EXECUTED' AND NEW.reconciled_outcome IS 'CONFIRMED_NOT_EXECUTED')
)
BEGIN
    SELECT RAISE(ABORT, 'action_message_queue_unknown_outcome_requires_signed_reconciliation');
END;

CREATE TRIGGER trg_conversations_before_delete
BEFORE DELETE ON conversations
BEGIN
    UPDATE conversations SET parent_conversation_id = NULL WHERE tenant_id = OLD.tenant_id AND parent_conversation_id = OLD.id;
    UPDATE user_profile_memories SET source_conversation_id = NULL WHERE tenant_id = OLD.tenant_id AND source_conversation_id = OLD.id;
    UPDATE action_message_queue SET conversation_id = NULL WHERE tenant_id = OLD.tenant_id AND conversation_id = OLD.id;
END;

-- 15. Clean own proactive jobs and offline outbox (0% TERCEROS / 0% TAINTED)
CREATE TABLE async_jobs_and_outbox (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    data_classification TEXT NOT NULL DEFAULT 'PERSONAL' CHECK (data_classification IN ('PERSONAL','INTERNAL')),
    is_tainted INTEGER NOT NULL DEFAULT 0 CHECK (is_tainted = 0),
    job_category TEXT NOT NULL CHECK (job_category IN ('PROACTIVE_CRON','OFFLINE_OUTBOX','VISION_OCR_OWN')),
    cron_or_trigger TEXT,
    output_sinks_json TEXT CHECK (output_sinks_json IS NULL OR json_valid(output_sinks_json)),
    payload_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED','RUNNING','COMPLETED','FAILED','DEAD_LETTER','CANCELLED')),
    lease_owner TEXT,
    locked_until TEXT,
    next_retry_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    idempotency_key TEXT,
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    UNIQUE (tenant_id, idempotency_key),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- 16. Chained audit epoch seals (append-only; per-tenant composite PK; integer sentinel 0; NO FK to tenants)
CREATE TABLE audit_epoch_seals (
    tenant_id TEXT NOT NULL,
    epoch_id INTEGER NOT NULL CHECK (epoch_id >= 1),
    seal_reason TEXT NOT NULL DEFAULT 'RETENTION_PURGE'
        CHECK (seal_reason IN ('GENESIS','RETENTION_PURGE','DR_RESTORE','KEY_ROTATION')),
    prev_seal_hash TEXT NOT NULL,
    last_purged_audit_id INTEGER NOT NULL CHECK (last_purged_audit_id >= 0),
    last_purged_entry_mac TEXT NOT NULL,
    audit_key_epoch INTEGER NOT NULL DEFAULT 1,
    sealed_at TEXT NOT NULL,
    server_sig_ed25519 BLOB NOT NULL,
    PRIMARY KEY (tenant_id, epoch_id),
    UNIQUE (tenant_id, prev_seal_hash),
    CHECK ((seal_reason = 'RETENTION_PURGE' AND last_purged_audit_id > 0)
        OR (seal_reason != 'RETENTION_PURGE' AND last_purged_audit_id = 0 AND last_purged_entry_mac = '0000000000000000000000000000000000000000000000000000000000000000'))
);

CREATE TRIGGER trg_audit_epoch_seals_no_update
BEFORE UPDATE ON audit_epoch_seals
BEGIN
    SELECT RAISE(ABORT, 'audit_epoch_seals_append_only_no_update');
END;

CREATE TRIGGER trg_audit_epoch_seals_no_delete
BEFORE DELETE ON audit_epoch_seals
BEGIN
    SELECT RAISE(ABORT, 'audit_epoch_seals_append_only_no_delete');
END;

-- 17. Immutable serialized, signed, and anchored audit log (0 PII; explicit epoch_id; DELETE only after RETENTION_PURGE seal)
CREATE TABLE security_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    audit_key_epoch INTEGER NOT NULL DEFAULT 1,
    event_type TEXT NOT NULL,
    risk_level TEXT CHECK (risk_level IS NULL OR risk_level IN ('L0','L1','L2','L3')),
    technical_metadata_json TEXT NOT NULL CHECK (json_valid(technical_metadata_json)),
    prev_mac TEXT NOT NULL,
    entry_mac TEXT NOT NULL,
    anchored_checkpoint_sig BLOB,
    timestamp TEXT NOT NULL,
    retain_until TEXT NOT NULL,
    CHECK (retain_until >= timestamp),
    FOREIGN KEY (tenant_id, epoch_id) REFERENCES audit_epoch_seals(tenant_id, epoch_id)
);

CREATE TRIGGER trg_security_audit_logs_no_update
BEFORE UPDATE ON security_audit_logs
BEGIN
    SELECT RAISE(ABORT, 'security_audit_logs_immutable_no_update');
END;

CREATE TRIGGER trg_security_audit_logs_delete_only_purged
BEFORE DELETE ON security_audit_logs
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM audit_epoch_seals
            WHERE tenant_id = OLD.tenant_id
              AND seal_reason = 'RETENTION_PURGE'
              AND epoch_id > OLD.epoch_id
              AND last_purged_audit_id >= OLD.id
              AND OLD.retain_until <= sealed_at
        )
        THEN RAISE(ABORT, 'security_audit_logs_delete_requires_retention_purge_seal')
    END;
END;

-- 18. Isolated L3 broker credentials (unreachable from MCP servers - RNF-10)
CREATE TABLE l3_broker_credentials (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    provider_scope TEXT NOT NULL,
    credentials_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    rotated_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- 19. RGPD Art. 17 erasure tombstones (NO FK to tenants for legal retention; mirrored in tombstones_ledger.enc)
CREATE TABLE rgpd_erasure_tombstones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    subject_hmac TEXT NOT NULL,
    erased_at TEXT NOT NULL,
    retain_until TEXT NOT NULL,
    CHECK (retain_until >= erased_at),
    UNIQUE (tenant_id, blind_key_version, subject_hmac)
);

-- 20. Identifier/alias links for Art. 17 erasure (7 tables)
CREATE TABLE subject_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    subject_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    entity_table TEXT NOT NULL CHECK (entity_table IN (
        'documents','conversations','user_profile_memories',
        'action_message_queue','user_context_rules',
        'async_jobs_and_outbox','vault_confidential_jobs'
    )),
    entity_id TEXT NOT NULL,
    deletion_mode TEXT NOT NULL DEFAULT 'DELETE_ROW' CHECK (deletion_mode IN ('DELETE_ROW','REDACT_SUBJECT')),
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, blind_key_version, subject_hmac, entity_table, entity_id)
);

-- 21. Deferred CONFIDENTIAL jobs (is_tainted = 1; backed up in vault)
CREATE TABLE vault_confidential_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    data_classification TEXT NOT NULL DEFAULT 'CONFIDENTIAL' CHECK (data_classification = 'CONFIDENTIAL'),
    is_tainted INTEGER NOT NULL DEFAULT 1 CHECK (is_tainted = 1),
    job_category TEXT NOT NULL CHECK (job_category IN ('CONFIDENTIAL_DEFERRED','VISION_OCR_CONFIDENTIAL')),
    payload_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED','RUNNING','COMPLETED','FAILED','DEAD_LETTER','CANCELLED')),
    lease_owner TEXT,
    locked_until TEXT,
    next_retry_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    idempotency_key TEXT,
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    UNIQUE (tenant_id, idempotency_key),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- Mandatory indexes (22) in nuka_vault.db
CREATE INDEX idx_sessions_device_exp ON sessions(tenant_id, device_id, expires_at);
CREATE INDEX idx_sessions_family ON sessions(token_family_id);
CREATE INDEX idx_conversations_tenant_upd ON conversations(tenant_id, user_id, updated_at DESC);
CREATE INDEX idx_messages_conv_created ON messages(tenant_id, conversation_id, created_at);
CREATE INDEX idx_memories_tenant_verified ON user_profile_memories(tenant_id, user_id, user_verified);
CREATE INDEX idx_documents_tenant_ns_exp ON documents(tenant_id, owner_user_id, namespace, expires_at);
CREATE INDEX idx_documents_subject_hmac ON documents(tenant_id, blind_key_version, subject_hmac);
CREATE INDEX idx_rag_chunks_doc ON rag_chunks_meta(tenant_id, document_id);
CREATE INDEX idx_rag_chunks_tenant_ns ON rag_chunks_meta(tenant_id, owner_user_id, namespace, expires_at);
CREATE INDEX idx_rules_tenant_user ON user_context_rules(tenant_id, owner_user_id, capability_scope);
CREATE INDEX idx_meeting_consent_tenant_exp ON meeting_consent_records(tenant_id, expires_at);
CREATE INDEX idx_action_queue_tenant_status ON action_message_queue(tenant_id, owner_user_id, status, expires_at);
CREATE INDEX idx_action_queue_target ON action_message_queue(tenant_id, blind_key_version, sender_or_target_hmac);
CREATE INDEX idx_async_jobs_tenant_cat_st ON async_jobs_and_outbox(tenant_id, owner_user_id, job_category, status, next_retry_at);
CREATE INDEX idx_async_jobs_lease ON async_jobs_and_outbox(status, locked_until);
CREATE INDEX idx_async_jobs_exp ON async_jobs_and_outbox(expires_at);
CREATE INDEX idx_conf_jobs_tenant_st ON vault_confidential_jobs(tenant_id, owner_user_id, status, next_retry_at);
CREATE INDEX idx_conf_jobs_lease ON vault_confidential_jobs(status, locked_until);
CREATE INDEX idx_conf_jobs_exp ON vault_confidential_jobs(expires_at);
CREATE INDEX idx_audit_logs_tenant_ts ON security_audit_logs(tenant_id, timestamp DESC);
CREATE INDEX idx_audit_seals_tenant ON audit_epoch_seals(tenant_id, epoch_id DESC);
CREATE INDEX idx_subject_links_lookup ON subject_links(tenant_id, blind_key_version, subject_hmac);
