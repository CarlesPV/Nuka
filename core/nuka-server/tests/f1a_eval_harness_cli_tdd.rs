//! Gate 1 TDD tests for dev-only `eval-harness` `--eval-token-file` CLI wiring.
//! Verifies that `--eval-token-file` is ONLY compiled under `#[cfg(feature = "eval-harness")]`
//! and strictly enforces fail-closed `0600` regular-file loading (`O_NOFOLLOW`, no empty/control).

use clap::Parser;
use nuka_server::cli::Cli;

#[cfg(not(feature = "eval-harness"))]
#[test]
fn release_sku_cli_rejects_eval_token_file_flag() {
    let parsed = Cli::try_parse_from([
        "nuka-server",
        "serve",
        "--data-dir",
        "/tmp/nuka-test",
        "--tenant-id",
        "t_release",
        "--eval-token-file",
        "/tmp/nuka-test/eval.token",
    ]);
    assert!(
        parsed.is_err(),
        "--eval-token-file MUST NOT exist when eval-harness feature is disabled"
    );
}

#[cfg(feature = "eval-harness")]
mod eval_harness_cli_tests {
    use super::*;
    use nuka_server::cli::Command;
    use nuka_server::http::eval_harness::load_eval_token_file;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_token_dir(label: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nuka_eval_tok_tdd_{}_{}_{}",
            std::process::id(),
            id,
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn eval_harness_cli_accepts_eval_token_file_flag() {
        let cli = Cli::try_parse_from([
            "nuka-server",
            "serve",
            "--data-dir",
            "/tmp/nuka-eval",
            "--tenant-id",
            "t_eval",
            "--bind",
            "127.0.0.1:8081",
            "--eval-token-file",
            "/tmp/nuka-eval/eval.token",
        ])
        .expect("eval-harness build must parse --eval-token-file");

        match cli.command {
            Some(Command::Serve {
                eval_token_file, ..
            }) => {
                assert_eq!(
                    eval_token_file,
                    Some(PathBuf::from("/tmp/nuka-eval/eval.token"))
                );
            }
            other => panic!("expected Command::Serve, got {other:?}"),
        }
    }

    #[test]
    fn load_eval_token_file_enforces_0600_and_rejects_symlinks_and_bad_content() {
        let dir = temp_token_dir("checks");
        let good = dir.join("eval.token");
        fs::write(&good, b"ephemeral-eval-token-0001\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            // 0644 must be rejected (fail-closed).
            fs::set_permissions(&good, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_eval_token_file(&good).is_err());

            // 0700 must be rejected.
            fs::set_permissions(&good, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(load_eval_token_file(&good).is_err());

            // Exact 0600 succeeds and trims trailing newline.
            fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).unwrap();
            let tok = load_eval_token_file(&good).expect("exact 0600 token file must succeed");
            assert_eq!(tok.as_str(), "ephemeral-eval-token-0001");

            // Symlink must be rejected (O_NOFOLLOW).
            let link = dir.join("eval.link");
            symlink(&good, &link).unwrap();
            assert!(load_eval_token_file(&link).is_err());

            // Empty / whitespace-only rejected.
            let empty = dir.join("empty.token");
            fs::write(&empty, b"   \n").unwrap();
            fs::set_permissions(&empty, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(load_eval_token_file(&empty).is_err());

            // Control characters rejected.
            let ctrl = dir.join("ctrl.token");
            fs::write(&ctrl, b"tok\x00evil").unwrap();
            fs::set_permissions(&ctrl, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(load_eval_token_file(&ctrl).is_err());

            // Oversized > 4096 bytes rejected.
            let huge = dir.join("huge.token");
            fs::write(&huge, vec![b'a'; 5000]).unwrap();
            fs::set_permissions(&huge, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(load_eval_token_file(&huge).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
