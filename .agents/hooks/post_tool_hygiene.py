#!/usr/bin/env python3
"""Antigravity PostToolUse tracker for Nuka.

Records edited workspace paths per conversation under artifactDirectoryPath/scratch/
so stop_gate_check.py can verify whether code changes require Gate 3-5 sign-off.
Input: camelCase JSON on stdin. Output: {} on stdout.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

CODE_PREFIXES = (
    "core/",
    "packs/",
    "bins/",
    "workers/",
    "client_flutter/",
    "config/",
    "prompts/",
    "scripts/",
    "evals/",
    "migrations/",
    "contracts/",
    "assets/branding_v3/",
)
ROOT_MANIFESTS = {"Cargo.toml", "deny.toml", "justfile"}


SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def normalize_rel(path_str: str, workspace_paths: list[str]) -> str | None:
    rel, _ = _match_workspace_rel(path_str, workspace_paths)
    return rel


def _match_workspace_rel(path_str: str, workspace_paths: list[str]) -> tuple[str | None, Path | None]:
    norm = path_str.replace("\\", "/")
    for ws in workspace_paths:
        if not isinstance(ws, str) or not ws:
            continue
        ws_norm = ws.replace("\\", "/").rstrip("/") + "/"
        if norm.lower().startswith(ws_norm.lower()):
            return norm[len(ws_norm):], Path(ws)
    return None, None


def main() -> None:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        sys.stdout.write("{}")
        return

    if not isinstance(data, dict) or data.get("error"):
        sys.stdout.write("{}")
        return

    tool_call = data.get("toolCall") or {}
    args = tool_call.get("args") or {}
    path_str = args.get("Path", "")
    workspace_paths = data.get("workspacePaths") or []
    artifact_dir = data.get("artifactDirectoryPath", "")
    conv_id = data.get("conversationId", "default")

    if isinstance(path_str, str) and isinstance(workspace_paths, list):
        rel, matched_ws = _match_workspace_rel(path_str, workspace_paths)
    else:
        rel, matched_ws = None, None

    if rel and artifact_dir:
        state_file = Path(artifact_dir) / "scratch" / ".nuka_hook_state.json"
        try:
            state_file.parent.mkdir(parents=True, exist_ok=True)
            state = json.loads(state_file.read_text(encoding="utf-8")) if state_file.exists() else {}
        except Exception:
            state = {}

        entry = state.get(conv_id) or {"code_edited": [], "docs_synced": False, "reminded": False}
        if rel.startswith(CODE_PREFIXES) or rel in ROOT_MANIFESTS:
            if rel not in entry["code_edited"]:
                entry["code_edited"].append(rel)
            entry["docs_synced"] = False
            entry["reminded"] = False
        elif rel.startswith("docs/codebase/"):
            entry["docs_synced"] = True

        state[conv_id] = entry
        try:
            state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
        except Exception:
            pass

    if rel and matched_ws is not None:
        try:
            import project_memory

            if not project_memory.is_state_path(rel):
                project_memory.record_file_activity(
                    matched_ws,
                    conv_id if isinstance(conv_id, str) else "default",
                    rel,
                )
        except Exception:
            pass

    sys.stdout.write("{}")


if __name__ == "__main__":
    main()
