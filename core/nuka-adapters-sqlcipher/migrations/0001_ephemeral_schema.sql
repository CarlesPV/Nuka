PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA user_version = 1;

-- 1. Ephemeral TERCEROS conversations (native or Taint Spillover mirror of conv_vlt_*)
CREATE TABLE ephem_conversations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    origin_type TEXT NOT NULL CHECK (origin_type IN ('NATIVE_TERCEROS','TAINT_SPILLOVER')),
    subject_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    title_enc BLOB,
    language TEXT NOT NULL DEFAULT 'es' CHECK (length(language) = 2 AND language GLOB '[a-z][a-z]'),
    compacted_summary_enc BLOB,
    key_version INTEGER NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, user_id, id),
    CHECK (updated_at >= created_at),
    CHECK (expires_at > created_at)
);

-- 2. Ephemeral TERCEROS messages (intra-ephemeral composite FK; 0 FKs to vault)
CREATE TABLE ephem_messages (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user','assistant','tool','system_marker')),
    subject_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    content_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    model_used TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, conversation_id) REFERENCES ephem_conversations(tenant_id, id) ON DELETE CASCADE
);

-- 3. Ephemeral TERCEROS documents (fixed namespace 'terceros_temporal')
CREATE TABLE ephem_documents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT 'terceros_temporal'
        CHECK (namespace = 'terceros_temporal'),
    source_module TEXT NOT NULL,
    subject_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    filename_enc BLOB NOT NULL,
    blob_path_enc BLOB,
    sha256_hash TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, id, owner_user_id, namespace),
    CHECK (expires_at > created_at)
);

-- 4. Ephemeral RAG chunks + virtual tables (intra-ephemeral composite FK + citation metadata)
CREATE TABLE ephem_rag_chunks_meta (
    rowid_id INTEGER PRIMARY KEY AUTOINCREMENT,
    chunk_id TEXT NOT NULL UNIQUE,
    document_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT 'terceros_temporal'
        CHECK (namespace = 'terceros_temporal'),
    subject_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    chunk_index INTEGER NOT NULL,
    page_number INTEGER,
    section_path_enc BLOB,
    char_start INTEGER,
    char_end INTEGER,
    content_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    embedding_model TEXT NOT NULL DEFAULT 'qwen3-embedding-0.6b-mrl768-int8',
    embedding_model_version TEXT NOT NULL DEFAULT 'v1',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK (expires_at > created_at),
    FOREIGN KEY (tenant_id, document_id, owner_user_id, namespace)
        REFERENCES ephem_documents(tenant_id, id, owner_user_id, namespace) ON DELETE CASCADE
);

-- 3 PARTITION KEYs verified in Day-1 Spike: tenant_id, namespace, owner_user_id
CREATE VIRTUAL TABLE ephem_vec_rag_chunks USING vec0(
    rowid_id INTEGER PRIMARY KEY,
    tenant_id TEXT PARTITION KEY,
    namespace TEXT PARTITION KEY,
    owner_user_id TEXT PARTITION KEY,
    embedding INT8[768] DISTANCE_METRIC=cosine
);

CREATE VIRTUAL TABLE ephem_fts_rag_chunks USING fts5(
    chunk_id UNINDEXED,
    tenant_id UNINDEXED,
    owner_user_id UNINDEXED,
    namespace UNINDEXED,
    tokens,
    tokenize = 'unicode61 remove_diacritics 2'
);
INSERT INTO ephem_fts_rag_chunks(ephem_fts_rag_chunks, rank) VALUES('secure-delete', 1);

CREATE TRIGGER trg_ephem_rag_chunks_no_update
BEFORE UPDATE ON ephem_rag_chunks_meta
BEGIN
    SELECT RAISE(ABORT, 'ephem_rag_chunks_meta_immutable_use_delete_insert');
END;

CREATE TRIGGER trg_ephem_rag_chunks_after_delete
AFTER DELETE ON ephem_rag_chunks_meta
BEGIN
    DELETE FROM ephem_vec_rag_chunks WHERE rowid_id = OLD.rowid_id;
    DELETE FROM ephem_fts_rag_chunks WHERE rowid = OLD.rowid_id;
END;

-- 5. Ephemeral TERCEROS L3 / INQUIRY queue (prefix 'act_eph_*'; 0 FKs to vault; cloud_byo forbidden)
CREATE TABLE ephem_action_message_queue (
    id TEXT PRIMARY KEY,
    wake_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    conversation_id TEXT,
    data_classification TEXT NOT NULL DEFAULT 'TERCEROS' CHECK (data_classification = 'TERCEROS'),
    source_module TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('L0','L1','L2','L3')),
    sender_or_target_hmac TEXT NOT NULL,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
    sender_or_target_enc BLOB NOT NULL,
    target_ascii_punycode TEXT NOT NULL,
    detected_language TEXT NOT NULL CHECK ((length(detected_language) = 2 AND detected_language GLOB '[a-z][a-z]') OR detected_language = 'und'),
    tool_name TEXT NOT NULL CHECK (tool_name != 'llm.escalate_cloud_byo'),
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
    FOREIGN KEY (tenant_id, owner_user_id, conversation_id) REFERENCES ephem_conversations(tenant_id, user_id, id) ON DELETE NO ACTION
);

CREATE TRIGGER trg_ephem_action_queue_reconcile_from_unknown
BEFORE UPDATE ON ephem_action_message_queue
WHEN OLD.status = 'UNKNOWN_EXTERNAL_OUTCOME' AND NOT (
    NEW.status = 'UNKNOWN_EXTERNAL_OUTCOME'
    OR (NEW.status = 'EXECUTED' AND NEW.reconciled_outcome IS 'CONFIRMED_EXECUTED')
    OR (NEW.status = 'RECONCILED_NOT_EXECUTED' AND NEW.reconciled_outcome IS 'CONFIRMED_NOT_EXECUTED')
)
BEGIN
    SELECT RAISE(ABORT, 'ephem_action_queue_unknown_outcome_requires_signed_reconciliation');
END;

CREATE TRIGGER trg_ephem_conversations_before_delete
BEFORE DELETE ON ephem_conversations
BEGIN
    UPDATE ephem_action_message_queue SET conversation_id = NULL WHERE tenant_id = OLD.tenant_id AND conversation_id = OLD.id;
END;

-- 6. 100% TERCEROS async jobs (0 taint laundering toward vault; lease/retry/idempotency)
CREATE TABLE ephem_async_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    job_category TEXT NOT NULL CHECK (job_category IN ('MEETING_BATCH','VISION_OCR_TERCEROS','TAINTED_DEFERRED')),
    consent_record_id TEXT,
    subject_hmac TEXT,
    blind_key_version INTEGER NOT NULL DEFAULT 1,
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
    expires_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key),
    CHECK (job_category != 'MEETING_BATCH' OR consent_record_id IS NOT NULL),
    CHECK (expires_at > created_at)
);

-- Mandatory indexes (12) in nuka_ephemeral.db
CREATE INDEX idx_ephem_conv_tenant_exp ON ephem_conversations(tenant_id, expires_at);
CREATE INDEX idx_ephem_conv_subject ON ephem_conversations(tenant_id, blind_key_version, subject_hmac);
CREATE INDEX idx_ephem_msg_conv_ts ON ephem_messages(tenant_id, conversation_id, created_at);
CREATE INDEX idx_ephem_msg_subject ON ephem_messages(tenant_id, blind_key_version, subject_hmac);
CREATE INDEX idx_ephem_doc_exp ON ephem_documents(tenant_id, owner_user_id, expires_at);
CREATE INDEX idx_ephem_doc_subject ON ephem_documents(tenant_id, blind_key_version, subject_hmac);
CREATE INDEX idx_ephem_rag_doc ON ephem_rag_chunks_meta(tenant_id, document_id);
CREATE INDEX idx_ephem_rag_exp ON ephem_rag_chunks_meta(tenant_id, owner_user_id, expires_at);
CREATE INDEX idx_ephem_act_status ON ephem_action_message_queue(tenant_id, owner_user_id, status, expires_at);
CREATE INDEX idx_ephem_act_target ON ephem_action_message_queue(tenant_id, blind_key_version, sender_or_target_hmac);
CREATE INDEX idx_ephem_jobs_cat_st ON ephem_async_jobs(tenant_id, owner_user_id, job_category, status, next_retry_at, expires_at);
CREATE INDEX idx_ephem_jobs_lease ON ephem_async_jobs(status, locked_until);
