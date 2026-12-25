//! Dual SQLCipher persistence adapter (`nuka_vault.db` + `nuka_ephemeral.db`).
//! Zero `reqwest`, zero `ort`.

pub const ADAPTER_NAME: &str = "nuka-adapters-sqlcipher";
