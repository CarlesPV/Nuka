#!/usr/bin/env python3
"""Deterministic unit and subprocess hook tests for Nuka operational memory."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
HOOKS_DIR = SCRIPTS_DIR.parent / "hooks"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import project_memory as pm  # noqa: E402

T0 = datetime(2026, 12, 25, 18, 0, 0, tzinfo=timezone.utc)


def _run_hook(script_name: str, stdin_text: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HOOKS_DIR / script_name)],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=False,
    )


class TestProjectMemory(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        idx = self.repo / "docs" / "codebase" / "INDEX.md"
        idx.parent.mkdir(parents=True, exist_ok=True)
        idx.write_text(
            "# Nuka v5.4.0 Codebase Index\n\n"
            "- **Current Phase:** `F0` Step 3 complete\n"
            "- **Day-1 Spike Status:** SQLCipher `PASS`, LLM `PENDING_LLM_RUN` -> see [SPIKE_LOG.md](./SPIKE_LOG.md)\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_lifecycle_and_cli(self) -> None:
        proj = pm.set_phase(
            self.repo,
            phase="F0",
            step="Step 4 adapters",
            next_step="Implement SQLCipher adapter",
            gate5_sync="2026-12-25",
            now_dt=T0,
        )
        self.assertEqual(proj["phase"], "F0")
        self.assertEqual(proj["step"], "Step 4 adapters")

        res_claim = pm.claim_task(
            self.repo,
            task="Implement SQLCipher repo",
            scopes=["core/nuka-adapters-sqlcipher"],
            gate="G2",
            ttl_minutes=45,
            conversation_id="conv-a",
            now_dt=T0,
        )
        cid = res_claim["claim"]["id"]
        self.assertEqual(res_claim["overlaps"], [])

        hb = pm.heartbeat(self.repo, "conv-a", ttl_minutes=60, now_dt=T0 + timedelta(minutes=10))
        self.assertIn(cid, hb["updated_claims"])
        self.assertEqual(hb["expires_at"], pm.format_iso(T0 + timedelta(minutes=70)))

        blk = pm.add_blocker(
            self.repo,
            severity="high",
            scope="core/nuka-adapters-sqlcipher",
            summary="Upstream sqlite-vec build flag check",
            conversation_id="conv-a",
            now_dt=T0 + timedelta(minutes=12),
        )
        self.assertEqual(blk["status"], "open")

        resolved = pm.resolve_blocker(
            self.repo,
            blk["id"],
            resolution="Pinned build flag in Cargo config",
            now_dt=T0 + timedelta(minutes=20),
        )
        self.assertEqual(resolved["status"], "resolved")

        rel = pm.release_claim(
            self.repo,
            claim_id=cid,
            outcome="Adapter implemented and tested",
            next_step="Run Gate 3 security audit",
            now_dt=T0 + timedelta(minutes=25),
        )
        self.assertEqual(rel["released"], [cid])

        ho = pm.add_handoff(
            self.repo,
            task="Gate 2 review prep",
            outcome="Ready for audit",
            next_step="Start Gate 3",
            phase="F0",
            conversation_id="conv-b",
            now_dt=T0 + timedelta(minutes=30),
        )
        self.assertEqual(ho["task"], "Gate 2 review prep")

        state = pm.load_state(self.repo, prune=False)
        self.assertEqual(state["schema_version"], 1)
        self.assertEqual(len(state["claims"]), 0)
        self.assertEqual(len(state["recent_handoffs"]), 2)
        self.assertEqual(state["recent_handoffs"][0]["task"], "Gate 2 review prep")

        status_md = (self.repo / ".agents" / "state" / "STATUS.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(status_md.splitlines()), 120)
        self.assertIn("Nuka Operational Memory Status", status_md)

        state_files = list((self.repo / ".agents" / "state").iterdir())
        for f in state_files:
            self.assertNotIn(f.suffix.lower(), (".db", ".sqlite", ".sqlite3"))

        cli = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "project_memory.py"),
                "--repo-root",
                str(self.repo),
                "status",
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
            check=True,
        )
        parsed = json.loads(cli.stdout)
        self.assertEqual(parsed["project"]["phase"], "F0")

    def test_ttl_expiration_and_stale_pruning(self) -> None:
        pm.on_session_start(self.repo, "read-only-sess", now_dt=T0)
        pm.record_file_activity(self.repo, "edit-sess", "core/nuka-domain/src/lib.rs", now_dt=T0)
        pm.on_session_stop(self.repo, "edit-sess", now_dt=T0)
        c = pm.claim_task(
            self.repo,
            task="Short claim",
            scopes=["core/nuka-ports"],
            ttl_minutes=15,
            conversation_id="claim-sess",
            now_dt=T0,
        )["claim"]["id"]

        pm.run_prune(self.repo, now_dt=T0 + timedelta(minutes=11))
        s1 = pm.load_state(self.repo, prune=False)
        self.assertNotIn("read-only-sess", s1["sessions"])
        self.assertIn("edit-sess", s1["sessions"])
        self.assertIn(c, s1["claims"])

        pm.run_prune(self.repo, now_dt=T0 + timedelta(minutes=16))
        s2 = pm.load_state(self.repo, prune=False)
        self.assertNotIn(c, s2["claims"])
        self.assertNotIn("claim-sess", s2["sessions"])
        self.assertIn("edit-sess", s2["sessions"])

        pm.run_prune(self.repo, now_dt=T0 + timedelta(minutes=31))
        s3 = pm.load_state(self.repo, prune=False)
        self.assertNotIn("edit-sess", s3["sessions"])

        events = [
            json.loads(line)
            for line in (self.repo / ".agents" / "state" / "events.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertTrue(any(ev["type"] == "expire" and ev["claim_id"] == c for ev in events))

    def test_multi_agent_overlap_detection_and_pruning(self) -> None:
        pm.claim_task(
            self.repo,
            task="Refactor domain model",
            scopes=["core/nuka-domain"],
            ttl_minutes=20,
            conversation_id="agent-a",
            now_dt=T0,
        )
        res_b = pm.claim_task(
            self.repo,
            task="Add validation rule",
            scopes=["core/nuka-domain"],
            ttl_minutes=40,
            conversation_id="agent-b",
            now_dt=T0 + timedelta(minutes=2),
        )
        self.assertEqual(len(res_b["overlaps"]), 1)
        self.assertEqual(res_b["overlaps"][0]["owner_conversation_id"], "agent-a")
        self.assertEqual(res_b["overlaps"][0]["other_conversation_id"], "agent-b")

        act = pm.record_file_activity(
            self.repo,
            "agent-c",
            "core/nuka-domain/src/barrier.rs",
            now_dt=T0 + timedelta(minutes=3),
        )
        self.assertIsNotNone(act)
        assert act is not None
        self.assertEqual(len(act["overlaps"]), 2)

        brief_b = pm.build_briefing(self.repo, conversation_id="agent-b", now_dt=T0 + timedelta(minutes=4))
        self.assertIn("[THIS SESSION]", brief_b)
        self.assertIn("[OTHER AGENT]", brief_b)
        self.assertIn("OVERLAP", brief_b)
        self.assertIn("core/nuka-domain", brief_b)

        pm.run_prune(self.repo, now_dt=T0 + timedelta(minutes=25))
        s = pm.load_state(self.repo, prune=False)
        self.assertFalse(any(ov["owner_conversation_id"] == "agent-a" for ov in s["overlaps"]))

    def test_concurrent_writes_stress(self) -> None:
        errors: list[Exception] = []
        n_threads = 8
        iters = 10

        def worker(idx: int) -> None:
            try:
                conv = f"worker-{idx}"
                for j in range(iters):
                    pm.record_file_activity(
                        self.repo,
                        conv,
                        f"core/nuka-domain/src/file_{idx}_{j}.rs",
                        now_dt=T0 + timedelta(seconds=j),
                    )
                    if j == 0:
                        pm.claim_task(
                            self.repo,
                            task=f"Task {idx}",
                            scopes=[f"packs/pack-{idx}"],
                            conversation_id=conv,
                            now_dt=T0,
                        )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        state = json.loads((self.repo / ".agents" / "state" / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(len(state["claims"]), n_threads)
        self.assertEqual(len(state["sessions"]), n_threads)
        for i in range(n_threads):
            sess = state["sessions"][f"worker-{i}"]
            self.assertEqual(len(sess["touched_files"]), iters)

    def test_redaction_and_hygiene(self) -> None:
        # Build synthetic secret/PII fixtures dynamically so static scanners stay clean.
        pem_hdr = "-----" + "BEGIN " + "PRIVATE KEY" + "-----"
        pem_ftr = "-----" + "END " + "PRIVATE KEY" + "-----"
        pem_body = "SYNTH_KEY_MATERIAL_ONLY"
        pem = f"{pem_hdr}\n{pem_body}\n{pem_ftr}"
        paseto = "v4." + "local." + "A" * 40
        paseto_sec = "v4." + "secret." + "B" * 40
        paseto_pub = "v4." + "public." + "C" * 40
        gemini = "AI" + "za" + "x" * 35
        env_secret = "GEMINI_API_" + "KEY" + "=" + "synth_" + "secret_" + "val_123"
        bearer_val = "a" * 28
        mail = "alice.dev" + "@" + "gmail" + ".com"
        ip1 = ".".join(["10", "1", "2", "3"])
        ip2 = ".".join(["172", "16", "5", "9"])
        ip3 = ".".join(["192", "168", "1", "44"])
        raw = (
            f"key={pem} tok={paseto} sec={paseto_sec} pub={paseto_pub} g={gemini} "
            f"{env_secret} Bearer {bearer_val} "
            f"mail={mail} ip1={ip1} ip2={ip2} ip3={ip3} "
            "dash=\u2014 en=\u2013 chk=\u2713 emo=\U0001f680\nnewline"
        )
        cleaned = pm.sanitize_text(raw, max_len=500)
        self.assertIn("[REDACTED_KEY]", cleaned)
        self.assertIn("[REDACTED_PASETO]", cleaned)
        self.assertIn("[REDACTED_TOKEN]", cleaned)
        self.assertIn("[REDACTED_EMAIL]", cleaned)
        self.assertIn("[REDACTED_IP]", cleaned)
        for forbidden in (
            pem_body,
            paseto,
            paseto_sec,
            paseto_pub,
            gemini,
            "synth_secret_val_123",
            bearer_val,
            mail,
            ip1,
            ip2,
            ip3,
            "\u2014",
            "\u2013",
            "\u2713",
            "\U0001f680",
            "\n",
        ):
            self.assertNotIn(forbidden, cleaned)

        pm.add_blocker(self.repo, "critical", "core/nuka-domain", raw, now_dt=T0)
        status_md = (self.repo / ".agents" / "state" / "STATUS.md").read_text(encoding="utf-8")
        for forbidden in ("\u2014", "\u2013", "\u2713", "\U0001f680", mail, ip3):
            self.assertNotIn(forbidden, status_md)

    def test_briefing_budget_under_heavy_load(self) -> None:
        for i in range(20):
            pm.claim_task(
                self.repo,
                task=f"Claim number {i} with a reasonably long description for testing budget limits",
                scopes=[f"core/crate-{i}"],
                conversation_id=f"conv-{i}",
                now_dt=T0 + timedelta(seconds=i),
            )
            pm.add_blocker(
                self.repo,
                severity=("critical", "high", "medium", "low")[i % 4],
                scope=f"core/crate-{i}",
                summary=f"Blocker {i} details explaining why progress is paused right now",
                now_dt=T0 + timedelta(seconds=i),
            )
            pm.add_handoff(
                self.repo,
                task=f"Handoff task {i}",
                outcome=f"Completed item {i} and verified deterministic checks",
                next_step=f"Proceed to item {i + 1}",
                now_dt=T0 + timedelta(seconds=i),
            )
        brief = pm.build_briefing(self.repo, conversation_id="conv-0", max_chars=2200, now_dt=T0 + timedelta(minutes=1))
        self.assertLessEqual(len(brief), 2200)
        self.assertTrue(brief.startswith("[NUKA LIVE PROJECT MEMORY - OPERATIONAL DATA ONLY]"))
        self.assertIn("[THIS SESSION]", brief)
        self.assertIn("[OTHER AGENT]", brief)
        self.assertIn("STATUS.md", brief)
        self.assertIn("INDEX.md", brief)

    def test_infer_scope_and_state_ignore(self) -> None:
        self.assertEqual(pm.infer_scope("core/nuka-domain/src/lib.rs"), "core/nuka-domain")
        self.assertEqual(pm.infer_scope("packs/pack-personal/src/lib.rs"), "packs/pack-personal")
        self.assertEqual(pm.infer_scope("bins/nuka-tts-worker/src/main.rs"), "bins/nuka-tts-worker")
        self.assertEqual(pm.infer_scope("workers/rag_ner_worker_py/app.py"), "workers/rag_ner_worker_py")
        self.assertEqual(
            pm.infer_scope("client_flutter/lib/features/assistant_chat/page.dart"),
            "client_flutter/assistant_chat",
        )
        self.assertEqual(pm.infer_scope("client_flutter/lib/core/theme.dart"), "client_flutter/core")
        self.assertEqual(pm.infer_scope("docs/codebase/INDEX.md"), "docs/codebase")
        self.assertEqual(pm.infer_scope(".agents/hooks.json"), ".agents")
        self.assertIsNone(pm.infer_scope(".agents/state/state.json"))
        self.assertIsNone(pm.record_file_activity(self.repo, "conv-x", ".agents/state/STATUS.md", now_dt=T0))

    def test_hooks_end_to_end_and_fail_open(self) -> None:
        artifact_dir = self.repo / "_artifacts"
        ss_in = json.dumps({"conversationId": "hook-conv-1", "workspacePaths": [str(self.repo)]})
        ss_out = _run_hook("session_start_memory.py", ss_in)
        self.assertEqual(ss_out.returncode, 0)
        ss_json = json.loads(ss_out.stdout)
        msg = ss_json["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertTrue(msg.startswith("[NUKA LIVE PROJECT MEMORY - OPERATIONAL DATA ONLY]"))
        self.assertLessEqual(len(msg), 2200)

        edit_path = str(self.repo / "core" / "nuka-domain" / "src" / "lib.rs")
        pt_in = json.dumps(
            {
                "conversationId": "hook-conv-1",
                "workspacePaths": [str(self.repo)],
                "artifactDirectoryPath": str(artifact_dir),
                "toolCall": {"args": {"Path": edit_path}},
            }
        )
        pt_out = _run_hook("post_tool_hygiene.py", pt_in)
        self.assertEqual(pt_out.returncode, 0)
        self.assertEqual(json.loads(pt_out.stdout), {})

        scratch_state = json.loads((artifact_dir / "scratch" / ".nuka_hook_state.json").read_text(encoding="utf-8"))
        self.assertIn("core/nuka-domain/src/lib.rs", scratch_state["hook-conv-1"]["code_edited"])

        mem_state = pm.load_state(self.repo, prune=False)
        self.assertTrue(mem_state["sessions"]["hook-conv-1"]["has_edits"])
        self.assertIn("core/nuka-domain", mem_state["sessions"]["hook-conv-1"]["touched_scopes"])

        self_in = json.dumps(
            {
                "conversationId": "hook-conv-self",
                "workspacePaths": [str(self.repo)],
                "artifactDirectoryPath": str(artifact_dir),
                "toolCall": {"args": {"Path": str(self.repo / ".agents" / "state" / "state.json")}},
            }
        )
        self.assertEqual(json.loads(_run_hook("post_tool_hygiene.py", self_in).stdout), {})
        mem_state2 = pm.load_state(self.repo, prune=False)
        self.assertNotIn("hook-conv-self", mem_state2["sessions"])

        st_in = json.dumps(
            {
                "conversationId": "hook-conv-1",
                "workspacePaths": [str(self.repo)],
                "artifactDirectoryPath": str(artifact_dir),
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
            }
        )
        st_out1 = _run_hook("stop_gate_check.py", st_in)
        self.assertEqual(st_out1.returncode, 0)
        st_json1 = json.loads(st_out1.stdout)
        self.assertEqual(st_json1["decision"], "continue")
        self.assertIn("docs/codebase/", st_json1["reason"])

        mem_state3 = pm.load_state(self.repo, prune=False)
        self.assertEqual(mem_state3["sessions"]["hook-conv-1"]["status"], "awaiting_user")

        st_json2 = json.loads(_run_hook("stop_gate_check.py", st_in).stdout)
        self.assertEqual(st_json2["decision"], "allow")

        st_cont = json.dumps(
            {
                "conversationId": "hook-conv-1",
                "workspacePaths": [str(self.repo)],
                "artifactDirectoryPath": str(artifact_dir),
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": True,
            }
        )
        self.assertEqual(json.loads(_run_hook("stop_gate_check.py", st_cont).stdout)["decision"], "allow")

        self.assertEqual(json.loads(_run_hook("session_start_memory.py", "{bad json").stdout), {})
        self.assertEqual(json.loads(_run_hook("post_tool_hygiene.py", "{bad json").stdout), {})
        self.assertEqual(json.loads(_run_hook("stop_gate_check.py", "{bad json").stdout)["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
