//! Nuka v5.4.0 backend server and unified `nuka-server admin` CLI.
//! Zero `ort`. Idle RSS budget <= 192 MiB.

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "nuka-server", version, about = "Nuka v5.4.0 hexagonal server")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Unified administrative CLI (no separate nuka-admin crate exists).
    Admin {
        #[command(subcommand)]
        action: AdminCommand,
    },
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Initialize dual SQLCipher databases and vault_header.json.
    InitVault,
    /// Emergency device revocation (including sole OWNER).
    RevokeDevice {
        #[arg(long)]
        bip39_recovery: bool,
    },
    /// Sneakernet import of TUF-signed android_crl_bundle.json.
    ImportCrl {
        /// Path to the signed CRL bundle JSON file.
        bundle: String,
    },
    /// Trigger or inspect atomic restic backup snapshot.
    Backup {
        #[arg(value_enum)]
        mode: BackupMode,
    },
    /// Deterministic HKDF epoch probe and disaster recovery restore.
    RestoreDr {
        #[arg(long, default_value_t = 128, value_parser = clap::value_parser!(u16).range(128..=4096))]
        max_epoch: u16,
    },
    /// Resumable REENCRYPT_ALL workflow (Runbook 2).
    Reencrypt {
        #[arg(value_enum)]
        mode: ReencryptMode,
    },
    /// Verify security_audit_logs HMAC chain and audit_epoch_seals.
    AuditVerify,
    /// Emergency halt (< 100 ms): freeze queues and terminate workers.
    KillSwitch,
    /// Export ET 64.4.d transparency sheet or SKU SBOM metadata.
    Export {
        #[arg(value_enum)]
        target: ExportTarget,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackupMode {
    Now,
    Status,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReencryptMode {
    Start,
    Resume,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportTarget {
    Et64,
    SbomInfo,
}

fn active_packs() -> Vec<&'static str> {
    let mut packs = Vec::new();
    #[cfg(any(
        feature = "sku-personal",
        feature = "sku-b2b-f40",
        feature = "sku-b2c-f4x"
    ))]
    {
        packs.push(pack_personal::PACK_ID);
        packs.push(pack_search::PACK_ID);
    }
    #[cfg(any(feature = "sku-personal", feature = "sku-b2c-f4x"))]
    packs.push(pack_domotics::PACK_ID);
    #[cfg(feature = "sku-b2b-f40")]
    packs.push(pack_corporate::PACK_ID);
    packs
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Admin { action }) => {
            println!(
                "nuka-server admin scaffold: {action:?} (packs: {:?})",
                active_packs()
            );
        }
        None => {
            println!(
                "nuka-server v{} scaffold (packs: {:?})",
                env!("CARGO_PKG_VERSION"),
                active_packs()
            );
        }
    }
}
