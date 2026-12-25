#!/usr/bin/env python3
"""Antigravity Stop hook for Nuka.

Reminds the agent once if production code files were modified in the current turn
without syncing AI-first codebase documentation under docs/codebase/ (Gate 5).
Respects continuationActive to prevent infinite loops.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _resolve_repo_root(workspace_paths: object) -> Path:
    if isinstance(workspace_paths, list):
        for candidate in workspace_paths:
            if isinstance(candidate, str) and candidate.strip():
                p = Path(candidate)
                if p.is_dir():
                    return p
    return Path(__file__).resolve().parents[2]


def _update_memory_on_stop(data: dict) -> None:
    try:
        import project_memory

        conv_id = data.get("conversationId") or "default"
        if not isinstance(conv_id, str):
            conv_id = "default"
        repo_root = _resolve_repo_root(data.get("workspacePaths"))
        project_memory.on_session_stop(repo_root, conv_id)
    except Exception:
        pass


def emit(decision: str = "allow", reason: str = "") -> None:
    payload: dict[str, str] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    sys.stdout.write(json.dumps(payload))
    sys.exit(0)


def main() -> None:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            emit("allow")
    except Exception:
        emit("allow")

    _update_memory_on_stop(data)

    if data.get("continuationActive") or data.get("terminationReason") != "NO_TOOL_CALL":
        emit("allow")

    artifact_dir = data.get("artifactDirectoryPath", "")
    conv_id = data.get("conversationId", "default")
    if not artifact_dir:
        emit("allow")

    state_file = Path(artifact_dir) / "scratch" / ".nuka_hook_state.json"
    if not state_file.exists():
        emit("allow")

    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
        entry = state.get(conv_id) or {}
    except Exception:
        emit("allow")

    code_edited = entry.get("code_edited") or []
    docs_synced = bool(entry.get("docs_synced"))
    reminded = bool(entry.get("reminded"))

    if code_edited and not docs_synced and not reminded:
        entry["reminded"] = True
        state[conv_id] = entry
        try:
            state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
        except Exception:
            pass
        sample = ", ".join(code_edited[:5])
        suffix = f" (+{len(code_edited) - 5} more)" if len(code_edited) > 5 else ""
        emit(
            "continue",
            f"Nuka Gate Reminder: Code files were modified ({sample}{suffix}) without updating docs/codebase/. "
            "Verify Gate 3 (Security/Compliance), Gate 4 (QA/Tests), and Gate 5 (nuka-code-docs) before concluding, "
            "or confirm they are not applicable for this step.",
        )

    emit("allow")


if __name__ == "__main__":
    main()
