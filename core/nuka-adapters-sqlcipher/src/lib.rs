#![deny(unsafe_code)]

//! Dual SQLCipher persistence adapter (`nuka_vault.db` + `nuka_ephemeral.db`).
//! Implements the 21+2 / 6+2 schemas, crash-safe copy-to-temp `rekey`, resumable `REENCRYPT_ALL`,
//! persistent `NUKT` tombstones, atomic forensic `vec0`/`FTS5` purges, and all 5 `nuka-ports` traits.
//! Zero `reqwest`, zero `ort`, zero wall-clock calls, zero SQL clock functions.

pub mod admin_ops;
pub mod audit;
pub mod chat_store;
pub mod device_store;
pub mod error;
pub mod ffi;
pub mod l3_store;
pub mod mcp_store;
pub mod migrations;
pub mod nukt_store;
pub mod pool;
pub mod pragmas;
pub mod rag_store;
pub mod reencrypt;
pub mod rekey;
pub mod repositories;
pub mod vault_header;
pub mod vector_fts;

pub const ADAPTER_NAME: &str = "nuka-adapters-sqlcipher";

pub use error::StorageError;
pub use pool::{DualStorageConfig, DualStoragePool};
pub use repositories::{
    SqlCipherAuditRepo, SqlCipherEphemeralRepo, SqlCipherVaultRepo, SqlCipherVectorStore,
};

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    #[test]
    fn sqlcipher_and_fts5_smoke() {
        let conn = Connection::open_in_memory().expect("in-memory connection");

        #[cfg(feature = "bundled-sqlcipher-vendored-openssl")]
        {
            let cipher_ver: String = conn
                .query_row("PRAGMA cipher_version;", [], |row| row.get(0))
                .expect("PRAGMA cipher_version must return SQLCipher version");
            assert!(
                !cipher_ver.trim().is_empty(),
                "SQLCipher cipher_version must not be empty"
            );
        }

        conn.execute_batch(
            "CREATE VIRTUAL TABLE fts_smoke USING fts5(body);
             INSERT INTO fts_smoke(body) VALUES ('nuka deterministic sqlcipher');",
        )
        .expect("FTS5 virtual table creation and insert");

        let hits: i64 = conn
            .query_row(
                "SELECT count(*) FROM fts_smoke WHERE fts_smoke MATCH 'sqlcipher';",
                [],
                |row| row.get(0),
            )
            .expect("FTS5 match query");
        assert_eq!(hits, 1);
    }
}
