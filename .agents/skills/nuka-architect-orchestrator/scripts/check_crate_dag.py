#!/usr/bin/env python3
"""Validate Nuka v5.4.0 15-crate hexagonal Cargo workspace DAG.

In pre-code state (no Cargo.toml at repo root), exits 0 with an informational
message so Gate 0 checks run cleanly before scaffolding.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
from typing import Dict, List, Set

MAX_CRATES = 15
EXPECTED_CRATES: Set[str] = {
    # 9 core/
    "nuka-domain",
    "nuka-ports",
    "nuka-infra-common",
    "nuka-application",
    "nuka-adapters-sqlcipher",
    "nuka-adapters-ai",
    "nuka-adapters-mcp",
    "nuka-adapters-push",
    "nuka-server",
    # 4 packs/
    "pack-personal",
    "pack-search",
    "pack-domotics",
    "pack-corporate",
    # 2 bins/
    "nuka-tts-worker",
    "nuka-gpu-gateway",
}

PACK_CRATES: Set[str] = {
    "pack-personal",
    "pack-search",
    "pack-domotics",
    "pack-corporate",
}

BANNED_ALL = ("aws-lc-sys", "aws-lc-fips-sys", "aws-lc-rs")
ORT_CRATES = ("ort", "ort-sys")


def collect_reachable(
    start_id: str,
    resolve_nodes: Dict[str, List[str]],
    pkg_names: Dict[str, str],
) -> Set[str]:
    visited: Set[str] = set()
    stack = [start_id]
    while stack:
        node = stack.pop()
        if node in visited:
            continue
        visited.add(node)
        for dep in resolve_nodes.get(node, []):
            if dep not in visited:
                stack.append(dep)
    return {pkg_names[pid] for pid in visited if pid in pkg_names}


def _is_normal_or_build_dep(dep_entry: dict) -> bool:
    dep_kinds = dep_entry.get("dep_kinds")
    if not dep_kinds:
        # Fallback if dep_kinds is omitted in synthetic metadata
        return True
    return any(dk.get("kind") in (None, "build") for dk in dep_kinds if isinstance(dk, dict))


def _feature_closure(features_map: dict, start_features: List[str]) -> Set[str]:
    visited: Set[str] = set()
    stack = list(start_features)
    while stack:
        feat = stack.pop()
        if feat in visited:
            continue
        visited.add(feat)
        for sub in features_map.get(feat, []):
            if isinstance(sub, str) and "/" not in sub and not sub.startswith("dep:") and sub not in visited:
                stack.append(sub)
    return visited


def collect_per_crate_tree(manifest: pathlib.Path, crate_name: str, normal_only: bool) -> Set[str]:
    cmd = [
        "cargo",
        "tree",
        "--manifest-path",
        str(manifest),
        "-p",
        crate_name,
        "--prefix",
        "none",
    ]
    if normal_only:
        cmd.extend(["-e", "normal,build"])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo tree failed for {crate_name} (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    names: Set[str] = set()
    for line in proc.stdout.splitlines():
        parts = line.strip().split()
        if parts:
            names.add(parts[0])
    return names


def validate_metadata(meta: dict, manifest: pathlib.Path | None = None) -> List[str]:
    errors: List[str] = []
    workspace_members: Set[str] = set(meta.get("workspace_members", []))
    packages = {p["id"]: p for p in meta.get("packages", [])}
    pkg_names = {pid: p["name"] for pid, p in packages.items()}
    ws_pkgs = {pkg_names[pid]: pid for pid in workspace_members if pid in pkg_names}

    if len(ws_pkgs) > MAX_CRATES:
        errors.append(
            f"Workspace has {len(ws_pkgs)} crates; Nuka v5.4.0 allows max {MAX_CRATES}."
        )

    unexpected = set(ws_pkgs.keys()) - EXPECTED_CRATES
    if unexpected:
        errors.append(f"Unexpected workspace crates: {sorted(unexpected)}")

    resolve = meta.get("resolve") or {}
    normal_nodes: Dict[str, List[str]] = {}
    all_nodes: Dict[str, List[str]] = {}
    for node in resolve.get("nodes", []):
        nid = node["id"]
        norm_deps: List[str] = []
        every_dep: List[str] = []
        for d in node.get("deps", []):
            dpkg = d.get("pkg")
            if not dpkg:
                continue
            every_dep.append(dpkg)
            if _is_normal_or_build_dep(d):
                norm_deps.append(dpkg)
        normal_nodes[nid] = norm_deps
        all_nodes[nid] = every_dep

    # Check direct hexagonal rules among workspace crates (normal/build deps only)
    if "nuka-domain" in ws_pkgs:
        dom_id = ws_pkgs["nuka-domain"]
        ws_deps = {pkg_names[d] for d in normal_nodes.get(dom_id, []) if d in workspace_members}
        if ws_deps:
            errors.append(f"nuka-domain must have 0 workspace deps, found: {sorted(ws_deps)}")

    if "nuka-ports" in ws_pkgs:
        ports_id = ws_pkgs["nuka-ports"]
        ws_deps = {pkg_names[d] for d in normal_nodes.get(ports_id, []) if d in workspace_members}
        forbidden = ws_deps - {"nuka-domain"}
        if forbidden:
            errors.append(f"nuka-ports may only depend on nuka-domain, found: {sorted(forbidden)}")

    if "nuka-application" in ws_pkgs:
        app_id = ws_pkgs["nuka-application"]
        ws_deps = {pkg_names[d] for d in normal_nodes.get(app_id, []) if d in workspace_members}
        forbidden = ws_deps - {"nuka-domain", "nuka-ports"}
        if forbidden:
            errors.append(
                f"nuka-application may only depend on nuka-domain/nuka-ports, found: {sorted(forbidden)}"
            )

    for pack in PACK_CRATES:
        if pack in ws_pkgs:
            pid = ws_pkgs[pack]
            ws_deps = {pkg_names[d] for d in normal_nodes.get(pid, []) if d in workspace_members}
            mutual = ws_deps & (PACK_CRATES - {pack})
            if mutual:
                errors.append(f"{pack} must not depend on sibling packs: {sorted(mutual)}")

    # Transitive banned-dependency checks per workspace crate.
    # When a real workspace manifest is available, use per-package `cargo tree -p`
    # so orthogonal features on `nuka-infra-common` are not falsely unified across crates.
    for name, pid in sorted(ws_pkgs.items()):
        if manifest is not None:
            reachable_all = collect_per_crate_tree(manifest, name, normal_only=False)
            reachable_norm = collect_per_crate_tree(manifest, name, normal_only=True)
        else:
            reachable_all = collect_reachable(pid, all_nodes, pkg_names)
            reachable_norm = collect_reachable(pid, normal_nodes, pkg_names)

        # aws-lc-* is banned EVERYWHERE (normal, build, and dev deps)
        banned_hit = sorted(reachable_all & set(BANNED_ALL))
        if banned_hit:
            errors.append(f"{name} transitively depends on banned aws-lc crates: {banned_hit}")

        # ort/ort-sys, reqwest, bip39 isolation on normal/build deps
        if name != "nuka-tts-worker":
            ort_hit = sorted(reachable_norm & set(ORT_CRATES))
            if ort_hit:
                errors.append(f"{name} must not link ort outside nuka-tts-worker: {ort_hit}")

        if name in ("nuka-tts-worker", "nuka-adapters-sqlcipher") and "reqwest" in reachable_norm:
            errors.append(f"{name} must have 0 reqwest dependencies.")

        if name == "nuka-gpu-gateway" and "bip39" in reachable_norm:
            errors.append("nuka-gpu-gateway must have 0 bip39 dependencies (zero-vault-key-at-rest).")

        if name == "nuka-tts-worker" and "bip39" in reachable_norm:
            errors.append("nuka-tts-worker must have 0 bip39 dependencies.")

        # Feature / SKU invariants
        pkg_features = packages[pid].get("features") or {}
        if "ci-system-sqlite" in pkg_features and name != "nuka-adapters-sqlcipher":
            errors.append(
                f"{name} must not declare feature 'ci-system-sqlite' (allowed only in nuka-adapters-sqlcipher)."
            )
        if name == "nuka-server":
            default_feats = pkg_features.get("default") or []
            closure = _feature_closure(pkg_features, list(default_feats))
            if "eval-harness" in closure:
                errors.append("nuka-server must not enable 'eval-harness' in default features.")
            b2b_closure = _feature_closure(pkg_features, ["sku-b2b-f40"])
            if "pack-domotics" in b2b_closure or any(
                "pack-domotics" in str(sub)
                for feat in b2b_closure
                for sub in pkg_features.get(feat, [])
            ):
                errors.append("nuka-server feature 'sku-b2b-f40' must exclude 'pack-domotics'.")
            if manifest is not None and "sku-b2b-f40" in pkg_features:
                proc_b2b = subprocess.run(
                    [
                        "cargo",
                        "tree",
                        "--manifest-path",
                        str(manifest),
                        "-p",
                        "nuka-server",
                        "--no-default-features",
                        "--features",
                        "sku-b2b-f40",
                        "-e",
                        "normal,build",
                        "--prefix",
                        "none",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc_b2b.returncode == 0:
                    b2b_pkgs = {ln.strip().split()[0] for ln in proc_b2b.stdout.splitlines() if ln.strip()}
                    if "pack-domotics" in b2b_pkgs:
                        errors.append("nuka-server --features sku-b2b-f40 transitively includes pack-domotics.")
        if name == "nuka-infra-common":
            default_feats = pkg_features.get("default") or []
            if default_feats:
                errors.append(
                    f"nuka-infra-common must have default = [], found: {sorted(default_feats)}"
                )
            c2pa_closure = _feature_closure(pkg_features, ["c2pa"]) if "c2pa" in pkg_features else set()
            for feat in c2pa_closure:
                for sub in pkg_features.get(feat, []):
                    if isinstance(sub, str) and ("reqwest" in sub or "openssl" in sub):
                        errors.append(
                            f"nuka-infra-common feature 'c2pa' must not enable reqwest/openssl (found {sub!r})."
                        )
            if manifest is not None and "c2pa" in pkg_features:
                proc_c2pa = subprocess.run(
                    [
                        "cargo",
                        "tree",
                        "--manifest-path",
                        str(manifest),
                        "-p",
                        "nuka-infra-common",
                        "--no-default-features",
                        "--features",
                        "c2pa",
                        "-e",
                        "normal,build",
                        "--prefix",
                        "none",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc_c2pa.returncode == 0:
                    c2pa_pkgs = {ln.strip().split()[0] for ln in proc_c2pa.stdout.splitlines() if ln.strip()}
                    forbidden_c2pa = sorted(c2pa_pkgs & {"reqwest", "openssl", "openssl-sys"})
                    if forbidden_c2pa:
                        errors.append(
                            f"nuka-infra-common --features c2pa transitively includes forbidden crates: {forbidden_c2pa}"
                        )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate Nuka v5.4.0 15-crate Cargo workspace DAG invariants."
    )
    parser.add_argument(
        "--root",
        "--repo-root",
        dest="root",
        default=None,
        help="Optional repository root directory (used to locate Cargo.toml when --manifest-path is omitted).",
    )
    parser.add_argument(
        "--manifest-path",
        default=None,
        help="Path to workspace Cargo.toml (default: Cargo.toml or <root>/Cargo.toml).",
    )
    parser.add_argument(
        "--metadata-json",
        default=None,
        help="Optional pre-captured `cargo metadata --format-version 1` JSON file.",
    )
    args = parser.parse_args()

    if args.metadata_json:
        meta_path = pathlib.Path(args.metadata_json)
        if not meta_path.exists():
            print(f"ERROR: metadata JSON not found: {meta_path}", file=sys.stderr)
            return 2
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    else:
        if args.manifest_path is not None:
            manifest = pathlib.Path(args.manifest_path)
        elif args.root is not None:
            manifest = pathlib.Path(args.root).resolve() / "Cargo.toml"
        else:
            manifest = pathlib.Path("Cargo.toml")
        if not manifest.exists():
            print(
                f"INFO: Pre-code state ({manifest} not found). "
                "DAG validator ready for 15 crates (9 core + 4 packs + 2 bins)."
            )
            return 0
        proc = subprocess.run(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--manifest-path",
                str(manifest),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            print(f"ERROR: cargo metadata failed:\n{proc.stderr}", file=sys.stderr)
            return proc.returncode
        meta = json.loads(proc.stdout)

    errors = validate_metadata(meta, manifest=None if args.metadata_json else manifest)
    if errors:
        print("DAG VALIDATION FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    count = len(meta.get("workspace_members", []))
    print(f"OK: Nuka workspace DAG valid ({count}/{MAX_CRATES} crates checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
