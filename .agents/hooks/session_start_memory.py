#!/usr/bin/env python3
"""Antigravity SessionStart hook for Nuka operational memory.

Reads camelCase JSON on stdin (conversationId, workspacePaths, etc.),
updates the local session registry, and injects a bounded operational briefing
via protojson injectSteps. Always fails open with {} and exit 0.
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


def main() -> None:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            sys.stdout.write("{}")
            return

        conv_id = data.get("conversationId") or "default"
        if not isinstance(conv_id, str):
            conv_id = "default"
        repo_root = _resolve_repo_root(data.get("workspacePaths"))

        import project_memory

        briefing = project_memory.on_session_start(repo_root, conv_id)
        payload = {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": briefing,
                    }
                }
            ]
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=True))
    except Exception:
        sys.stdout.write("{}")


if __name__ == "__main__":
    main()
