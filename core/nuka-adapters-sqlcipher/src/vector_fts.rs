//! Hybrid RAG storage (`vec0` INT8[768] with 3 `PARTITION KEY`s + FTS5 `secure-delete=1`),
//! explicit `rowid = rag_chunks_meta.rowid_id` anchoring, integrity checks, and atomic forensic
//! `vec0` swap + `wal_checkpoint(TRUNCATE)` + `incremental_vacuum(200)`.

use nuka_domain::ScopedUserCtx;
use rusqlite::{Connection, params};

use crate::error::StorageError;
use crate::pragmas::CheckpointStats;
#[cfg(feature = "sqlite-vec")]
use crate::pragmas::{incremental_vacuum, wal_checkpoint_truncate};

/// Fixed MRL embedding dimensionality for `vec_rag_chunks` and `ephem_vec_rag_chunks`.
pub const EMBEDDING_DIM: usize = 768;

/// Input payload for inserting a RAG chunk across metadata, `vec0`, and `FTS5`.
#[derive(Debug, Clone)]
pub struct RagChunkInput {
    pub chunk_id: String,
    pub document_id: String,
    pub namespace: String,
    pub data_classification: String,
    pub is_tainted: bool,
    pub key_version: u32,
    pub chunk_index: i64,
    pub page_number: Option<i64>,
    pub section_path_enc: Option<Vec<u8>>,
    pub char_start: Option<i64>,
    pub char_end: Option<i64>,
    pub content_enc: Vec<u8>,
    pub tokens: String,
    pub embedding: [i8; EMBEDDING_DIM],
    pub subject_hmac: Option<String>,
    pub blind_key_version: u32,
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// Result row from a `vec0` cosine similarity search.
#[derive(Debug, Clone, PartialEq)]
pub struct VectorSearchHit {
    pub rowid_id: i64,
    pub chunk_id: String,
    pub distance: f64,
}

/// Result row from an FTS5 keyword search.
#[derive(Debug, Clone, PartialEq)]
pub struct FtsSearchHit {
    pub rowid_id: i64,
    pub chunk_id: String,
}

/// Quantizes a finite 768-d `f32` embedding to symmetric `INT8[768]` with L2 normalization.
pub fn quantize_f32_to_i8_768(embedding: &[f32]) -> Result<[i8; EMBEDDING_DIM], StorageError> {
    if embedding.len() != EMBEDDING_DIM {
        return Err(StorageError::InvalidArgument(format!(
            "expected {EMBEDDING_DIM}-dim embedding, got {}",
            embedding.len()
        )));
    }
    let mut norm_sq = 0.0f64;
    for &x in embedding {
        if !x.is_finite() {
            return Err(StorageError::InvalidArgument(
                "embedding contains non-finite value (NaN or Inf)".to_owned(),
            ));
        }
        let xf = f64::from(x);
        norm_sq += xf * xf;
    }
    let mut out = [0i8; EMBEDDING_DIM];
    if norm_sq == 0.0 {
        return Ok(out);
    }
    let max_abs = embedding.iter().map(|v| v.abs()).fold(0.0f32, f32::max);
    let scale = if max_abs > 0.0 { 127.0 / max_abs } else { 0.0 };
    for (dst, &src) in out.iter_mut().zip(embedding.iter()) {
        let q = (src * scale).round().clamp(-127.0, 127.0);
        *dst = q as i8;
    }
    Ok(out)
}

#[cfg(feature = "sqlite-vec")]
fn i8_embedding_to_bytes(emb: &[i8; EMBEDDING_DIM]) -> [u8; EMBEDDING_DIM] {
    let mut bytes = [0u8; EMBEDDING_DIM];
    for (dst, &src) in bytes.iter_mut().zip(emb.iter()) {
        *dst = src as u8;
    }
    bytes
}

/// Inserts a chunk atomically into `rag_chunks_meta`, `vec_rag_chunks`, and `fts_rag_chunks`
/// with explicit `rowid = rag_chunks_meta.rowid_id`.
pub fn insert_vault_rag_chunk(
    conn: &Connection,
    ctx: &ScopedUserCtx,
    input: &RagChunkInput,
) -> Result<i64, StorageError> {
    #[cfg(not(feature = "sqlite-vec"))]
    {
        let _ = (conn, ctx, input);
        Err(StorageError::UnsupportedFeature("sqlite-vec"))
    }
    #[cfg(feature = "sqlite-vec")]
    {
        let tenant = ctx.tenant_id().as_str();
        let owner = ctx.owner_user_id().as_str();
        let emb_bytes = i8_embedding_to_bytes(&input.embedding);
        let sp_name = "nuka_vault_rag_ins";
        conn.execute_batch(&format!("SAVEPOINT {sp_name};"))?;
        let res = (|| -> Result<i64, StorageError> {
            conn.execute(
                "INSERT INTO rag_chunks_meta(
                    chunk_id, document_id, tenant_id, owner_user_id, namespace,
                    data_classification, is_tainted, key_version, chunk_index,
                    page_number, section_path_enc, char_start, char_end,
                    content_enc, expires_at, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16);",
                params![
                    input.chunk_id,
                    input.document_id,
                    tenant,
                    owner,
                    input.namespace,
                    input.data_classification,
                    i64::from(input.is_tainted),
                    i64::from(input.key_version),
                    input.chunk_index,
                    input.page_number,
                    input.section_path_enc,
                    input.char_start,
                    input.char_end,
                    input.content_enc,
                    input.expires_at,
                    input.created_at,
                ],
            )?;
            let rowid_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO vec_rag_chunks(rowid_id, tenant_id, namespace, owner_user_id, embedding)
                 VALUES (?1, ?2, ?3, ?4, vec_int8(?5));",
                params![rowid_id, tenant, input.namespace, owner, &emb_bytes[..]],
            )?;
            conn.execute(
                "INSERT INTO fts_rag_chunks(rowid, chunk_id, tenant_id, owner_user_id, namespace, tokens)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
                params![rowid_id, input.chunk_id, tenant, owner, input.namespace, input.tokens],
            )?;
            Ok(rowid_id)
        })();
        match res {
            Ok(rowid_id) => {
                conn.execute_batch(&format!("RELEASE SAVEPOINT {sp_name};"))?;
                Ok(rowid_id)
            }
            Err(err) => {
                let _ = conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {sp_name}; RELEASE SAVEPOINT {sp_name};"
                ));
                Err(err)
            }
        }
    }
}

/// Inserts a chunk atomically into `ephem_rag_chunks_meta`, `ephem_vec_rag_chunks`, and
/// `ephem_fts_rag_chunks` with explicit `rowid = ephem_rag_chunks_meta.rowid_id`.
pub fn insert_ephem_rag_chunk(
    conn: &Connection,
    ctx: &ScopedUserCtx,
    input: &RagChunkInput,
) -> Result<i64, StorageError> {
    #[cfg(not(feature = "sqlite-vec"))]
    {
        let _ = (conn, ctx, input);
        Err(StorageError::UnsupportedFeature("sqlite-vec"))
    }
    #[cfg(feature = "sqlite-vec")]
    {
        let subject_hmac = input.subject_hmac.as_deref().ok_or_else(|| {
            StorageError::InvalidArgument("ephemeral RAG chunk requires subject_hmac".to_owned())
        })?;
        let expires_at = input.expires_at.as_deref().ok_or_else(|| {
            StorageError::InvalidArgument("ephemeral RAG chunk requires expires_at".to_owned())
        })?;
        let tenant = ctx.tenant_id().as_str();
        let owner = ctx.owner_user_id().as_str();
        let emb_bytes = i8_embedding_to_bytes(&input.embedding);
        let sp_name = "nuka_ephem_rag_ins";
        conn.execute_batch(&format!("SAVEPOINT {sp_name};"))?;
        let res = (|| -> Result<i64, StorageError> {
            conn.execute(
                "INSERT INTO ephem_rag_chunks_meta(
                    chunk_id, document_id, tenant_id, owner_user_id, namespace,
                    subject_hmac, blind_key_version, chunk_index,
                    page_number, section_path_enc, char_start, char_end,
                    content_enc, key_version, expires_at, created_at
                ) VALUES (?1, ?2, ?3, ?4, 'terceros_temporal', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15);",
                params![
                    input.chunk_id,
                    input.document_id,
                    tenant,
                    owner,
                    subject_hmac,
                    i64::from(input.blind_key_version),
                    input.chunk_index,
                    input.page_number,
                    input.section_path_enc,
                    input.char_start,
                    input.char_end,
                    input.content_enc,
                    i64::from(input.key_version),
                    expires_at,
                    input.created_at,
                ],
            )?;
            let rowid_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO ephem_vec_rag_chunks(rowid_id, tenant_id, namespace, owner_user_id, embedding)
                 VALUES (?1, ?2, 'terceros_temporal', ?3, vec_int8(?4));",
                params![rowid_id, tenant, owner, &emb_bytes[..]],
            )?;
            conn.execute(
                "INSERT INTO ephem_fts_rag_chunks(rowid, chunk_id, tenant_id, owner_user_id, namespace, tokens)
                 VALUES (?1, ?2, ?3, ?4, 'terceros_temporal', ?5);",
                params![rowid_id, input.chunk_id, tenant, owner, input.tokens],
            )?;
            Ok(rowid_id)
        })();
        match res {
            Ok(rowid_id) => {
                conn.execute_batch(&format!("RELEASE SAVEPOINT {sp_name};"))?;
                Ok(rowid_id)
            }
            Err(err) => {
                let _ = conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {sp_name}; RELEASE SAVEPOINT {sp_name};"
                ));
                Err(err)
            }
        }
    }
}

/// Performs a 3-partition-key cosine similarity search on `vec_rag_chunks`.
pub fn search_vault_vec(
    conn: &Connection,
    ctx: &ScopedUserCtx,
    namespace: &str,
    embedding: &[i8; EMBEDDING_DIM],
    top_k: usize,
) -> Result<Vec<VectorSearchHit>, StorageError> {
    #[cfg(not(feature = "sqlite-vec"))]
    {
        let _ = (conn, ctx, namespace, embedding, top_k);
        Err(StorageError::UnsupportedFeature("sqlite-vec"))
    }
    #[cfg(feature = "sqlite-vec")]
    {
        if top_k == 0 {
            return Ok(Vec::new());
        }
        let emb_bytes = i8_embedding_to_bytes(embedding);
        let k = i64::try_from(top_k)
            .map_err(|_| StorageError::InvalidArgument("top_k exceeds i64::MAX".to_owned()))?;
        let mut stmt = conn.prepare(
            "SELECT m.rowid_id, m.chunk_id, v.distance
             FROM vec_rag_chunks v
             JOIN rag_chunks_meta m ON m.rowid_id = v.rowid_id
             WHERE v.embedding MATCH vec_int8(?1)
               AND k = ?2
               AND v.tenant_id = ?3
               AND v.namespace = ?4
               AND v.owner_user_id = ?5
             ORDER BY v.distance ASC;",
        )?;
        let rows = stmt.query_map(
            params![
                &emb_bytes[..],
                k,
                ctx.tenant_id().as_str(),
                namespace,
                ctx.owner_user_id().as_str()
            ],
            |r| {
                Ok(VectorSearchHit {
                    rowid_id: r.get(0)?,
                    chunk_id: r.get(1)?,
                    distance: r.get(2)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

/// Performs a 3-partition-key cosine similarity search on `ephem_vec_rag_chunks`.
pub fn search_ephem_vec(
    conn: &Connection,
    ctx: &ScopedUserCtx,
    embedding: &[i8; EMBEDDING_DIM],
    top_k: usize,
) -> Result<Vec<VectorSearchHit>, StorageError> {
    #[cfg(not(feature = "sqlite-vec"))]
    {
        let _ = (conn, ctx, embedding, top_k);
        Err(StorageError::UnsupportedFeature("sqlite-vec"))
    }
    #[cfg(feature = "sqlite-vec")]
    {
        if top_k == 0 {
            return Ok(Vec::new());
        }
        let emb_bytes = i8_embedding_to_bytes(embedding);
        let k = i64::try_from(top_k)
            .map_err(|_| StorageError::InvalidArgument("top_k exceeds i64::MAX".to_owned()))?;
        let mut stmt = conn.prepare(
            "SELECT m.rowid_id, m.chunk_id, v.distance
             FROM ephem_vec_rag_chunks v
             JOIN ephem_rag_chunks_meta m ON m.rowid_id = v.rowid_id
             WHERE v.embedding MATCH vec_int8(?1)
               AND k = ?2
               AND v.tenant_id = ?3
               AND v.namespace = 'terceros_temporal'
               AND v.owner_user_id = ?4
             ORDER BY v.distance ASC;",
        )?;
        let rows = stmt.query_map(
            params![
                &emb_bytes[..],
                k,
                ctx.tenant_id().as_str(),
                ctx.owner_user_id().as_str()
            ],
            |r| {
                Ok(VectorSearchHit {
                    rowid_id: r.get(0)?,
                    chunk_id: r.get(1)?,
                    distance: r.get(2)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

/// Searches `fts_rag_chunks` scoped strictly by `ScopedUserCtx` and `namespace`.
pub fn search_vault_fts(
    conn: &Connection,
    ctx: &ScopedUserCtx,
    namespace: &str,
    query: &str,
    top_k: usize,
) -> Result<Vec<FtsSearchHit>, StorageError> {
    if top_k == 0 || query.trim().is_empty() {
        return Ok(Vec::new());
    }
    let limit = i64::try_from(top_k)
        .map_err(|_| StorageError::InvalidArgument("top_k exceeds i64::MAX".to_owned()))?;
    let mut stmt = conn.prepare(
        "SELECT rowid, chunk_id
         FROM fts_rag_chunks
         WHERE fts_rag_chunks MATCH ?1
           AND tenant_id = ?2
           AND owner_user_id = ?3
           AND namespace = ?4
         ORDER BY bm25(fts_rag_chunks) ASC
         LIMIT ?5;",
    )?;
    let rows = stmt.query_map(
        params![
            query,
            ctx.tenant_id().as_str(),
            ctx.owner_user_id().as_str(),
            namespace,
            limit
        ],
        |r| {
            Ok(FtsSearchHit {
                rowid_id: r.get(0)?,
                chunk_id: r.get(1)?,
            })
        },
    )?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Searches `ephem_fts_rag_chunks` scoped strictly by `ScopedUserCtx`.
pub fn search_ephem_fts(
    conn: &Connection,
    ctx: &ScopedUserCtx,
    query: &str,
    top_k: usize,
) -> Result<Vec<FtsSearchHit>, StorageError> {
    if top_k == 0 || query.trim().is_empty() {
        return Ok(Vec::new());
    }
    let limit = i64::try_from(top_k)
        .map_err(|_| StorageError::InvalidArgument("top_k exceeds i64::MAX".to_owned()))?;
    let mut stmt = conn.prepare(
        "SELECT rowid, chunk_id
         FROM ephem_fts_rag_chunks
         WHERE ephem_fts_rag_chunks MATCH ?1
           AND tenant_id = ?2
           AND owner_user_id = ?3
           AND namespace = 'terceros_temporal'
         ORDER BY bm25(ephem_fts_rag_chunks) ASC
         LIMIT ?4;",
    )?;
    let rows = stmt.query_map(
        params![
            query,
            ctx.tenant_id().as_str(),
            ctx.owner_user_id().as_str(),
            limit
        ],
        |r| {
            Ok(FtsSearchHit {
                rowid_id: r.get(0)?,
                chunk_id: r.get(1)?,
            })
        },
    )?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Runs FTS5 `integrity-check` against an allowlisted table name only.
pub fn verify_fts5_integrity(conn: &Connection, table_name: &str) -> Result<(), StorageError> {
    match table_name {
        "fts_rag_chunks" | "ephem_fts_rag_chunks" => {
            conn.execute_batch(&format!(
                "INSERT INTO {table_name}({table_name}) VALUES('integrity-check');"
            ))?;
            Ok(())
        }
        _ => Err(StorageError::InvalidArgument(format!(
            "FTS5 table not allowlisted: {table_name}"
        ))),
    }
}

/// Atomically rebuilds a `vec0` virtual table to forensically purge deleted vectors.
///
/// NOTE: `sqlite-vec 0.1.9` sets `xRename = 0` (see upstream issue #43), so
/// `ALTER TABLE ..._tmp RENAME TO ...` leaves shadow tables under the old `_tmp_*` prefix
/// and breaks subsequent KNN queries (`no such table: main.<table>_chunks`).
/// Rebuilding in-place inside a single `BEGIN IMMEDIATE ... COMMIT` transaction by staging
/// surviving rows in `Zeroizing<Vec<u8>>` RAM buffers avoids shadow-table desync and never
/// touches plaintext disk, while remaining fully atomic on rollback.
#[cfg(feature = "sqlite-vec")]
fn purge_vec0_atomic_inner(
    conn: &Connection,
    vec_table: &str,
    meta_table: &str,
    fts_table: &str,
    trigger_name: &str,
) -> Result<CheckpointStats, StorageError> {
    use zeroize::Zeroizing;

    struct SurvivingVecRow {
        rowid_id: i64,
        tenant_id: String,
        namespace: String,
        owner_user_id: String,
        embedding: Zeroizing<Vec<u8>>,
    }

    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let rebuild_res: Result<(), StorageError> = (|| {
        // 1. Snapshot surviving rows (in RAM, zeroized on drop).
        let surviving: Vec<SurvivingVecRow> = {
            let mut stmt = conn.prepare(&format!(
                "SELECT rowid_id, tenant_id, namespace, owner_user_id, embedding
                 FROM {vec_table};"
            ))?;
            stmt.query_map([], |r| {
                let raw: Vec<u8> = r.get(4)?;
                Ok(SurvivingVecRow {
                    rowid_id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    namespace: r.get(2)?,
                    owner_user_id: r.get(3)?,
                    embedding: Zeroizing::new(raw),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };

        // 2. Drop delete trigger and old vec0 table + shadow tables, then recreate fresh.
        conn.execute_batch(&format!(
            "DROP TRIGGER IF EXISTS {trigger_name};
             DROP TABLE {vec_table};
             CREATE VIRTUAL TABLE {vec_table} USING vec0(
                 rowid_id INTEGER PRIMARY KEY,
                 tenant_id TEXT PARTITION KEY,
                 namespace TEXT PARTITION KEY,
                 owner_user_id TEXT PARTITION KEY,
                 embedding INT8[768] DISTANCE_METRIC=cosine
             );"
        ))?;

        // 3. Re-insert surviving vectors using explicit `vec_int8(...)`.
        {
            let mut insert_stmt = conn.prepare(&format!(
                "INSERT INTO {vec_table}(rowid_id, tenant_id, namespace, owner_user_id, embedding)
                 VALUES (?1, ?2, ?3, ?4, vec_int8(?5));"
            ))?;
            for row in &surviving {
                insert_stmt.execute(params![
                    row.rowid_id,
                    row.tenant_id,
                    row.namespace,
                    row.owner_user_id,
                    row.embedding.as_slice()
                ])?;
            }
        }

        // 4. Recreate the AFTER DELETE trigger linking meta -> vec0 & FTS5.
        conn.execute_batch(&format!(
            "CREATE TRIGGER {trigger_name}
             AFTER DELETE ON {meta_table}
             BEGIN
                 DELETE FROM {vec_table} WHERE rowid_id = OLD.rowid_id;
                 DELETE FROM {fts_table} WHERE rowid = OLD.rowid_id;
             END;"
        ))?;
        Ok(())
    })();

    match rebuild_res {
        Ok(()) => conn.execute_batch("COMMIT;")?,
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(err);
        }
    }

    let stats = wal_checkpoint_truncate(conn, true)?;
    incremental_vacuum(conn, 200)?;
    Ok(stats)
}

/// Atomically rebuilds `vec_rag_chunks` to forensically purge deleted vectors,
/// then runs `wal_checkpoint(TRUNCATE)` (`busy == 0`) and `incremental_vacuum(200)`.
pub fn purge_vault_vec0_atomic(conn: &Connection) -> Result<CheckpointStats, StorageError> {
    #[cfg(not(feature = "sqlite-vec"))]
    {
        let _ = conn;
        Err(StorageError::UnsupportedFeature("sqlite-vec"))
    }
    #[cfg(feature = "sqlite-vec")]
    {
        purge_vec0_atomic_inner(
            conn,
            "vec_rag_chunks",
            "rag_chunks_meta",
            "fts_rag_chunks",
            "trg_rag_chunks_after_delete",
        )
    }
}

/// Atomically rebuilds `ephem_vec_rag_chunks` to forensically purge deleted vectors,
/// then runs `wal_checkpoint(TRUNCATE)` (`busy == 0`) and `incremental_vacuum(200)`.
pub fn purge_ephem_vec0_atomic(conn: &Connection) -> Result<CheckpointStats, StorageError> {
    #[cfg(not(feature = "sqlite-vec"))]
    {
        let _ = conn;
        Err(StorageError::UnsupportedFeature("sqlite-vec"))
    }
    #[cfg(feature = "sqlite-vec")]
    {
        purge_vec0_atomic_inner(
            conn,
            "ephem_vec_rag_chunks",
            "ephem_rag_chunks_meta",
            "ephem_fts_rag_chunks",
            "trg_ephem_rag_chunks_after_delete",
        )
    }
}
