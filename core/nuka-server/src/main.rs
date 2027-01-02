#![deny(unsafe_code)]

//! Nuka v5.4.0 backend server binary and unified `nuka-server admin` CLI.
//! Zero `ort`. Idle RSS budget <= 192 MiB.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use nuka_adapters_sqlcipher::admin_ops::load_revocation_cache;
use nuka_infra_common::crypto::RedactingJsonLayer;
use nuka_infra_common::crypto::disable_core_dumps;
use nuka_infra_common::system_clock::SystemClock;
use nuka_server::admin::{OsCommandRunner, execute_admin};
use nuka_server::cli::{Cli, Command};
use nuka_server::http::{AuditHttpState, serve_loopback, validate_loopback_bind};
use nuka_server::seed::load_seed_512;
use nuka_server::{ServerError, active_packs, compiled_sku};
use tracing_subscriber::prelude::*;

fn init_tracing(clock: Arc<SystemClock>) {
    let layer = RedactingJsonLayer::with_clock(std::io::stderr(), clock);
    let _ = tracing_subscriber::registry().with(layer).try_init();
}

fn verify_jinja_artifact_startup(
    models_lock_path: &Path,
    jinja_artifact_id: &str,
) -> Result<(), ServerError> {
    let lock_root = match models_lock_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let verifier = nuka_adapters_ai::models_lock::ModelsLockVerifier::from_file(models_lock_path)
        .map_err(|err| {
        ServerError::InvalidInput(format!(
            "failed to load models.lock.json for Jinja SHA-256 verification: {err}"
        ))
    })?;
    verifier
        .verify_artifact(jinja_artifact_id, lock_root)
        .map_err(|err| {
            ServerError::InvalidInput(format!("Jinja artifact SHA-256 verification failed: {err}"))
        })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_serve(
    data_dir: PathBuf,
    tenant_id: String,
    bind: SocketAddr,
    seed_file: Option<PathBuf>,
    llama_url: Option<String>,
    llama_model: String,
    llama_api_key_file: Option<PathBuf>,
    models_lock: Option<PathBuf>,
    jinja_artifact_id: String,
    #[cfg(feature = "eval-harness")] eval_token_file: Option<PathBuf>,
    #[cfg(feature = "eval-harness")] canary_file: Option<PathBuf>,
    clock: Arc<SystemClock>,
) -> Result<(), ServerError> {
    let valid_bind = validate_loopback_bind(bind)?;

    // Verify pinned Jinja template SHA-256 fail-closed BEFORE opening DB or binding TCP.
    if let Some(lock_path) = models_lock.as_deref() {
        verify_jinja_artifact_startup(lock_path, &jinja_artifact_id)?;
    }

    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    let seed = load_seed_512(seed_file.as_deref(), &mut locked)?;

    let cfg = nuka_adapters_sqlcipher::pool::DualStorageConfig {
        vault_path: data_dir.join("nuka_vault.db"),
        header_path: data_dir.join("vault_header.json"),
        ephemeral_path: data_dir.join("nuka_ephemeral.db"),
        tenant_id: tenant_id.clone(),
        high_priority_capacity: nuka_adapters_sqlcipher::pool::DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: nuka_adapters_sqlcipher::pool::DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    if !cfg.vault_path.exists() || !cfg.header_path.exists() {
        return Err(ServerError::NotFound(
            "vault database or vault_header.json not found in data_dir".to_owned(),
        ));
    }
    let pool = Arc::new(
        nuka_adapters_sqlcipher::pool::DualStoragePool::open_or_init(cfg, &seed, clock.clone())?,
    );

    // Preload cross-DB revocation cache BEFORE binding the TCP listener.
    let revocation_cache = Arc::new(load_revocation_cache(&pool, &tenant_id)?);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let mut state = AuditHttpState::new_zeroizing(pool, revocation_cache, clock, tenant_id, seed);

    #[cfg(feature = "eval-harness")]
    if let Some(eval_tok_path) = eval_token_file {
        let eval_tok = nuka_server::http::eval_harness::load_eval_token_file(&eval_tok_path)?;
        state = state.with_eval_token_zeroizing(eval_tok.into_zeroizing());
    }

    #[cfg(feature = "eval-harness")]
    if let Some(canary_path) = canary_file {
        let canary = nuka_server::http::eval_harness::load_eval_canary_file(&canary_path)?;
        state = state.with_eval_canary_zeroizing(canary.into_zeroizing());
    }

    match (llama_url, llama_api_key_file) {
        (Some(url), Some(key_path)) => {
            let api_key = nuka_adapters_ai::api_key::load_api_key_file(&key_path)
                .map_err(|err| ServerError::InvalidInput(err.to_string()))?;
            let client = Arc::new(
                nuka_adapters_ai::llama_client::LlamaRouterClient::new(
                    nuka_adapters_ai::llama_client::LlamaRouterConfig {
                        base_url: url,
                        model_id: llama_model,
                        api_key,
                        timeout_ms: 60_000,
                    },
                )
                .map_err(|err| ServerError::InvalidInput(err.to_string()))?,
            );
            let provider = Arc::new(nuka_adapters_ai::llama_client::SyncLlamaProvider::new(
                client,
                rt.handle().clone(),
                0,
                nuka_application::context_budget::ContextWindowProfile::Ctx4096
                    .limits()
                    .output_and_reasoning_max,
            ));
            state = state.with_llm(provider);
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(ServerError::InvalidInput(
                "--llama-url and --llama-api-key-file must be supplied together".to_owned(),
            ));
        }
        (None, None) => {}
    }

    rt.block_on(serve_loopback(valid_bind, Arc::new(state)))
}

fn main() {
    #[cfg(unix)]
    if let Err(err) = disable_core_dumps() {
        eprintln!("error: failed to disable core dumps: {err}");
        std::process::exit(1);
    }
    #[cfg(not(unix))]
    let _ = disable_core_dumps();
    let clock = Arc::new(SystemClock::new());
    init_tracing(clock.clone());

    let cli = Cli::parse();
    match cli.command {
        Some(Command::Admin { action }) => {
            let stdin = std::io::stdin();
            let mut locked = stdin.lock();
            let runner = OsCommandRunner;
            match execute_admin(action, clock, &mut locked, &runner) {
                Ok(output) => match serde_json::to_string_pretty(&output) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("error: failed to serialize output: {e}");
                        std::process::exit(1);
                    }
                },
                Err(err) => {
                    eprintln!("error: {err}");
                    std::process::exit(1);
                }
            }
        }
        Some(Command::Serve {
            data_dir,
            tenant_id,
            bind,
            seed_file,
            llama_url,
            llama_model,
            llama_api_key_file,
            models_lock,
            jinja_artifact_id,
            #[cfg(feature = "eval-harness")]
            eval_token_file,
            #[cfg(feature = "eval-harness")]
            canary_file,
        }) => {
            if let Err(err) = run_serve(
                data_dir,
                tenant_id,
                bind,
                seed_file,
                llama_url,
                llama_model,
                llama_api_key_file,
                models_lock,
                jinja_artifact_id,
                #[cfg(feature = "eval-harness")]
                eval_token_file,
                #[cfg(feature = "eval-harness")]
                canary_file,
                clock,
            ) {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
        None => {
            println!(
                "nuka-server v{} (sku: {}, packs: {:?})",
                env!("CARGO_PKG_VERSION"),
                compiled_sku(),
                active_packs()
            );
        }
    }
}
