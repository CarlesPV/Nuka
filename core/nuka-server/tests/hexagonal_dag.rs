//! Fitness test verifying the 15-crate hexagonal DAG via `cargo metadata`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

#[test]
fn workspace_has_exact_15_crates_and_valid_boundaries() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ws_manifest = manifest_dir.join("../../Cargo.toml");

    let output = Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--manifest-path",
        ])
        .arg(&ws_manifest)
        .output()
        .expect("cargo metadata must run");

    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let meta: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let packages = meta["packages"].as_array().expect("packages array");
    assert_eq!(
        packages.len(),
        15,
        "Nuka v5.4.0 workspace must contain exactly 15 crates"
    );

    let ws_names: HashSet<&str> = packages.iter().filter_map(|p| p["name"].as_str()).collect();

    let mut deps_by_pkg: HashMap<&str, HashSet<&str>> = HashMap::new();
    for pkg in packages {
        let name = pkg["name"].as_str().unwrap();
        let deps = pkg["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["kind"].is_null() || d["kind"].as_str() == Some("build"))
            .filter_map(|d| d["name"].as_str())
            .filter(|dep_name| ws_names.contains(dep_name))
            .collect::<HashSet<_>>();
        deps_by_pkg.insert(name, deps);
    }

    assert!(
        deps_by_pkg["nuka-domain"].is_empty(),
        "nuka-domain must have 0 workspace deps"
    );
    assert!(
        deps_by_pkg["nuka-ports"]
            .iter()
            .all(|d| *d == "nuka-domain"),
        "nuka-ports may only depend on nuka-domain"
    );
    assert!(
        deps_by_pkg["nuka-application"]
            .iter()
            .all(|d| *d == "nuka-domain" || *d == "nuka-ports"),
        "nuka-application may only depend on nuka-domain and nuka-ports"
    );

    let packs = [
        "pack-personal",
        "pack-search",
        "pack-domotics",
        "pack-corporate",
    ];
    for pack in packs {
        for other in packs {
            if pack != other {
                assert!(
                    !deps_by_pkg[pack].contains(other),
                    "{pack} must not depend on sibling pack {other}"
                );
            }
        }
    }
}
