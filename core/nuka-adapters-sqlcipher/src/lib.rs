//! Dual SQLCipher persistence adapter (`nuka_vault.db` + `nuka_ephemeral.db`).
//! Zero `reqwest`, zero `ort`.

pub const ADAPTER_NAME: &str = "nuka-adapters-sqlcipher";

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
