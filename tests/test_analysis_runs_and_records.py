"""Phase 3/4: honest attempt records, fallback not cached, analysis_runs rows."""
import json
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "psycopg2", "psycopg2.pool"]:
    sys.modules.setdefault(mod, MagicMock())

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api.analysis_run_store import (  # noqa: E402
    ANALYSIS_RUNS_DDL, COLUMNS, build_analysis_run_row, persist_analysis_run,
)
from backend.api.cross_tier_orchestrator import TierAttempt  # noqa: E402

REJECTED_VR = {
    "validation_version": "fov-v1.1",
    "validation_status": "REJECTED",
    "reason": "Analysis contradicted protected forensic facts (1 contradiction(s), 1 rejected claim(s))",
    "metrics": {"provider": "gemini", "model": "gemini-flash-lite-latest"},
    "rejected_claims": [{"claim_id": "c2", "status": "CONTRADICTED", "reason": "x", "statement": "s"}],
}


class TestAttemptRecord(unittest.TestCase):
    def test_rejected_cloud_attempt_names_answering_model(self):
        a = TierAttempt(attempt_number=2, tier="CLOUD_LLM", provider="rule_engine", model="rule_engine",
                        execution_status="FALLBACK_RULE_BASED", validation_status="REJECTED",
                        reason="CLOUD_FORENSIC_VALIDATION_REJECTED", latency_ms=1.0, validation_result=REJECTED_VR)
        d = a.to_dict()
        self.assertEqual(d["provider"], "rule_engine")  # unchanged meaning
        self.assertEqual(d["attempted_provider"], "gemini")
        self.assertEqual(d["answered_model"], "gemini-flash-lite-latest")

    def test_failed_attempt_without_output_has_no_model(self):
        vr = {"validation_status": "VALID", "metrics": {"provider": "rule_engine", "model": "rule_engine"}}
        a = TierAttempt(attempt_number=1, tier="LOCAL_LLM", provider="rule_engine", model="rule_engine",
                        execution_status="FALLBACK_RULE_BASED", validation_status="VALID",
                        reason="LOCAL_PROVIDER_TIMEOUT", latency_ms=30000.0, validation_result=vr)
        d = a.to_dict()
        self.assertEqual(d["attempted_provider"], "ollama")
        self.assertIsNone(d["answered_model"])

    def test_successful_local_attempt(self):
        a = TierAttempt(attempt_number=1, tier="LOCAL_LLM", provider="ollama", model="qwen2.5:1.5b",
                        execution_status="SUCCESS", validation_status="VALID", reason="ACCEPTED", latency_ms=5.0)
        self.assertEqual(a.to_dict()["answered_model"], "qwen2.5:1.5b")

    def test_rule_attempt(self):
        a = TierAttempt(attempt_number=1, tier="RULE_BASED", provider="rule_engine", model="rule_engine",
                        execution_status="SUCCESS", validation_status="VALID", reason="ACCEPTED", latency_ms=0.3)
        d = a.to_dict()
        self.assertEqual(d["attempted_provider"], "rule_engine")
        self.assertIsNone(d["answered_model"])


ORCH_RESULT = {
    "session_id": "7dc9eb4962c5",
    "initial_tier": "LOCAL_LLM", "final_tier": "RULE_BASED", "final_status": "FALLBACK_RULE_BASED",
    "orchestration_reason": "ALL_GENERATIVE_TIERS_EXHAUSTED", "final_provider": "rule_engine", "model": "rule_engine",
    "fallback_reason": "Generative analysis failed", "forensic_evidence_hash": "fh", "analysis_context_hash": "ch",
    "validated_analysis": {"incident_summary": "rule summary"},
    "metrics": {"total_orchestration_latency_ms": 1234.5},
    "attempts": [
        {"attempt_number": 1, "tier": "LOCAL_LLM", "provider": "rule_engine", "model": "rule_engine",
         "attempted_provider": "ollama", "answered_model": None, "execution_status": "FALLBACK_RULE_BASED",
         "validation_status": "VALID", "reason": "LOCAL_PROVIDER_TIMEOUT", "latency_ms": 30000.0,
         "raw_model_analysis": None, "validation_result": {"validation_status": "VALID"}},
        {"attempt_number": 2, "tier": "CLOUD_LLM", "provider": "rule_engine", "model": "rule_engine",
         "attempted_provider": "gemini", "answered_model": "gemini-flash-lite-latest",
         "execution_status": "FALLBACK_RULE_BASED", "validation_status": "REJECTED",
         "reason": "CLOUD_FORENSIC_VALIDATION_REJECTED", "latency_ms": 41599.7,
         "raw_model_analysis": {"claims": [{"claim_id": "c2"}]}, "validation_result": REJECTED_VR},
        {"attempt_number": 3, "tier": "RULE_BASED", "provider": "rule_engine", "model": "rule_engine",
         "attempted_provider": "rule_engine", "answered_model": None, "execution_status": "FALLBACK_RULE_BASED",
         "validation_status": "VALID", "reason": "ALL_GENERATIVE_TIERS_EXHAUSTED", "latency_ms": 0.4,
         "raw_model_analysis": None, "validation_result": None},
    ],
}

# The executor's requested_tier is the ROUTED tier, not the forced one: here the
# session routes to LOCAL_LLM while CLOUD_LLM was forced (as on the live system).
FORCED_RESULT = {
    "session_id": "c7bc3dde2e71", "requested_tier": "LOCAL_LLM", "executed_tier": "RULE_BASED",
    "provider": "rule_engine", "model": "rule_engine", "status": "FALLBACK_RULE_BASED",
    "fallback_reason": "FORENSIC_VALIDATION_REJECTED: ...", "forensic_evidence_hash": "fh2",
    "analysis_context_hash": "ch2", "validated_analysis": {"incident_summary": "fallback"},
    "raw_model_analysis": {"claims": []}, "validation_result": REJECTED_VR, "metrics": {"latency_ms": 99.0},
}


class TestRowBuilding(unittest.TestCase):
    NOW = datetime(2026, 12, 8, 14, 0, 0, tzinfo=timezone.utc)

    def test_orchestrated_row(self):
        row = build_analysis_run_row("orchestrate", "7dc9eb4962c5", ORCH_RESULT, "fov-v1.1", now=self.NOW)
        self.assertEqual(set(row), set(COLUMNS))
        self.assertEqual((row["initial_tier"], row["final_tier"], row["final_status"]),
                         ("LOCAL_LLM", "RULE_BASED", "FALLBACK_RULE_BASED"))
        self.assertEqual(row["attempt_count"], 3)
        self.assertEqual(row["validation_version"], "fov-v1.1")
        self.assertEqual(row["forensic_evidence_hash"], "fh")
        self.assertIsNone(row["executed_at"].tzinfo)
        attempts = json.loads(row["attempts"])
        self.assertEqual(attempts[1]["answered_model"], "gemini-flash-lite-latest")
        self.assertEqual(attempts[1]["fov_validation_status"], "REJECTED")
        self.assertEqual(attempts[1]["rejected_claims"][0]["claim_id"], "c2")
        raw = json.loads(row["raw_model_outputs"])
        self.assertEqual(len(raw), 1)
        self.assertEqual(raw[0]["model"], "gemini-flash-lite-latest")
        self.assertEqual(json.loads(row["final_analysis"])["incident_summary"], "rule summary")
        self.assertEqual(row["latency_ms"], 1234.5)

    def test_forced_row(self):
        row = build_analysis_run_row("ai-analysis", "c7bc3dde2e71", FORCED_RESULT, "fov-v1.1",
                                     now=self.NOW, forced_tier="CLOUD_LLM")
        # initial_tier is the routed tier; the tier tried is the forced one
        self.assertEqual((row["initial_tier"], row["final_tier"]), ("LOCAL_LLM", "RULE_BASED"))
        a = json.loads(row["attempts"])[0]
        self.assertEqual(a["tier"], "CLOUD_LLM")
        self.assertEqual(a["attempted_provider"], "gemini")
        self.assertEqual(a["answered_model"], "gemini-flash-lite-latest")
        self.assertEqual(a["rejected_claims"][0]["status"], "CONTRADICTED")
        raw = json.loads(row["raw_model_outputs"])
        self.assertEqual(len(raw), 1)
        self.assertEqual(raw[0]["tier"], "CLOUD_LLM")

    def test_forced_cloud_success_after_model_fallback(self):
        """Shape of the live 2026-12-08 run: routed LOCAL, forced CLOUD, lite model answered."""
        live = {
            "session_id": "7dc9eb4962c5", "requested_tier": "LOCAL_LLM", "executed_tier": "CLOUD_LLM",
            "provider": "gemini", "model": "gemini-flash-lite-latest", "status": "SUCCESS",
            "forensic_evidence_hash": "cc64", "analysis_context_hash": "9ae3",
            "validated_analysis": {"incident_summary": "x"}, "raw_model_analysis": {"claims": []},
            "validation_result": {"validation_version": "fov-v1.1", "validation_status": "VALID",
                                  "metrics": {"provider": "gemini", "model": "gemini-flash-lite-latest"}},
            "metrics": {"latency_ms": 68621.7, "retry_count": 3, "provider_fallback_used": True},
        }
        row = build_analysis_run_row("execute:CLOUD_LLM", "7dc9eb4962c5", live, "fov-v1.1", forced_tier="CLOUD_LLM")
        a = json.loads(row["attempts"])[0]
        self.assertEqual((a["tier"], a["attempted_provider"], a["provider"]), ("CLOUD_LLM", "gemini", "gemini"))
        self.assertEqual(a["answered_model"], "gemini-flash-lite-latest")
        self.assertEqual(a["retry_count"], 3)
        self.assertTrue(a["provider_fallback_used"])
        self.assertEqual((row["initial_tier"], row["final_tier"]), ("LOCAL_LLM", "CLOUD_LLM"))

    def test_forced_local_fallback_to_rule_keeps_tried_tier(self):
        res = dict(FORCED_RESULT, validation_result={"validation_status": "VALID",
                   "metrics": {"provider": "rule_engine", "model": "rule_engine"}},
                   raw_model_analysis=None, fallback_reason="LOCAL timeout")
        a = json.loads(build_analysis_run_row("execute:LOCAL_LLM", "s", res, "v", forced_tier="LOCAL_LLM")["attempts"])[0]
        self.assertEqual((a["tier"], a["attempted_provider"]), ("LOCAL_LLM", "ollama"))
        self.assertIsNone(a["answered_model"])
        self.assertEqual(a["retry_count"], 0)
        self.assertFalse(a["provider_fallback_used"])

    def test_validation_version_taken_from_result(self):
        res = dict(FORCED_RESULT, validation_result=dict(REJECTED_VR, validation_version="fov-v1"))
        row = build_analysis_run_row("execute:CLOUD_LLM", "s", res, "fov-v1.1", forced_tier="CLOUD_LLM")
        self.assertEqual(row["validation_version"], "fov-v1")

    def test_ddl_is_append_only_without_ttl(self):
        self.assertIn("CREATE TABLE IF NOT EXISTS analysis_runs", ANALYSIS_RUNS_DDL)
        self.assertIn("MergeTree", ANALYSIS_RUNS_DDL)
        self.assertNotIn("TTL", ANALYSIS_RUNS_DDL)
        for col in COLUMNS:
            self.assertIn(col, ANALYSIS_RUNS_DDL)


class TestPersist(unittest.TestCase):
    def test_insert_called_with_columns(self):
        client = MagicMock()
        row = build_analysis_run_row("orchestrate", "s", ORCH_RESULT, "fov-v1.1")
        self.assertTrue(persist_analysis_run(client, row))
        args, kwargs = client.insert.call_args
        self.assertEqual(args[0], "analysis_runs")
        self.assertEqual(kwargs["column_names"], COLUMNS)
        self.assertEqual(len(args[1][0]), len(COLUMNS))

    def test_insert_failure_never_raises(self):
        client = MagicMock()
        client.insert.side_effect = RuntimeError("clickhouse down")
        row = build_analysis_run_row("orchestrate", "s", ORCH_RESULT, "fov-v1.1")
        self.assertFalse(persist_analysis_run(client, row))

    def test_no_client(self):
        self.assertFalse(persist_analysis_run(None, build_analysis_run_row("orchestrate", "s", ORCH_RESULT, "v")))


class TestEndpointRecordingAndCache(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        class MockHTTPException(Exception):
            def __init__(self, status_code=500, detail=""):
                self.status_code, self.detail = status_code, detail
                super().__init__(detail)
        fastapi_mock = sys.modules.setdefault("fastapi", MagicMock())
        if isinstance(fastapi_mock, MagicMock):
            fastapi_mock.HTTPException = MockHTTPException
            fastapi_mock.FastAPI.return_value.get.side_effect = lambda *a, **kw: lambda f: f
            fastapi_mock.FastAPI.return_value.post.side_effect = lambda *a, **kw: lambda f: f
        from backend.api import main as api_main
        cls.m = api_main

    async def test_orchestrate_records_run(self):
        m = self.m
        orch = MagicMock()
        orch.to_dict.return_value = dict(ORCH_RESULT)
        case_file = {"session": {}, "auth_attempts": [], "commands": [], "assessment": {}, "threat_intel": None,
                     "behavioral_complexity": 4.6, "analysis_routing": {"analysis_tier": "LOCAL_LLM"}}
        ev = MagicMock()
        ev.compute_forensic_evidence_hash.return_value = "fh"
        client = MagicMock()
        with patch.object(m, "get_session_case_file", new=AsyncMock(return_value=case_file)), \
             patch.object(m, "build_forensic_fact_block", return_value={}), \
             patch.object(m, "build_canonical_forensic_evidence", return_value=ev), \
             patch.object(m, "build_canonical_analysis_context", return_value=MagicMock()), \
             patch.object(m, "orchestrate_session_analysis", new=AsyncMock(return_value=orch)), \
             patch.object(m, "clickhouse_client", client):
            res = await m.orchestrate_session_analysis_endpoint(session_id="7dc9eb4962c5")
        self.assertEqual(res["final_tier"], "RULE_BASED")
        client.insert.assert_called_once()
        values = dict(zip(COLUMNS, client.insert.call_args[0][1][0]))
        self.assertEqual(values["endpoint"], "orchestrate")
        self.assertEqual(values["session_id"], "7dc9eb4962c5")
        self.assertEqual(values["validation_version"], m.FOV_VERSION)

    async def test_forced_execute_records_forced_tier(self):
        m = self.m
        exec_res = MagicMock()
        exec_res.to_dict.return_value = dict(FORCED_RESULT)  # routed LOCAL_LLM
        case_file = {"session": {}, "auth_attempts": [], "commands": [], "assessment": {}, "threat_intel": None,
                     "behavioral_complexity": 4.6, "analysis_routing": {"analysis_tier": "LOCAL_LLM"}}
        ev = MagicMock()
        ev.compute_forensic_evidence_hash.return_value = "fh"
        client = MagicMock()
        with patch.object(m, "get_session_case_file", new=AsyncMock(return_value=case_file)), \
             patch.object(m, "build_forensic_fact_block", return_value={}), \
             patch.object(m, "build_canonical_forensic_evidence", return_value=ev), \
             patch.object(m, "build_canonical_analysis_context", return_value=MagicMock()), \
             patch.object(m, "execute_session_analysis", new=AsyncMock(return_value=exec_res)), \
             patch.object(m, "clickhouse_client", client):
            await m.execute_session_analysis_endpoint(session_id="c7bc3dde2e71", force_tier="cloud_llm")
        values = dict(zip(COLUMNS, client.insert.call_args[0][1][0]))
        self.assertEqual(values["endpoint"], "execute:CLOUD_LLM")
        self.assertEqual(values["initial_tier"], "LOCAL_LLM")
        a = json.loads(values["attempts"])[0]
        self.assertEqual((a["tier"], a["attempted_provider"]), ("CLOUD_LLM", "gemini"))

    async def _run_deception(self, endpoint_name, client, **kwargs):
        m = self.m
        orch = MagicMock()
        orch.to_dict.return_value = dict(ORCH_RESULT)
        case_file = {"session": {}, "auth_attempts": [], "commands": [], "assessment": {}, "threat_intel": None,
                     "behavioral_complexity": 4.6, "analysis_routing": {"analysis_tier": "LOCAL_LLM"}}
        ev = MagicMock()
        ev.compute_forensic_evidence_hash.return_value = "fh"
        decision = MagicMock()
        decision.to_dict.return_value = {"decision": "observe"}
        applied = MagicMock()
        applied.to_dict.return_value = {"applied": False, "dry_run": True}
        with patch.object(m, "get_session_case_file", new=AsyncMock(return_value=case_file)), \
             patch.object(m, "build_forensic_fact_block", return_value={}), \
             patch.object(m, "build_canonical_forensic_evidence", return_value=ev), \
             patch.object(m, "build_canonical_analysis_context", return_value=MagicMock()), \
             patch("backend.api.cross_tier_orchestrator.orchestrate_session_analysis",
                   new=AsyncMock(return_value=orch)), \
             patch("backend.api.deception_controller.extract_validated_decision_state", return_value={}), \
             patch("backend.api.deception_controller.decide_deception_action", return_value=decision), \
             patch("backend.api.deception_controller.apply_deception_action", return_value=applied), \
             patch.object(m, "clickhouse_client", client):
            return await getattr(m, endpoint_name)(session_id="7dc9eb4962c5", **kwargs)

    async def test_deception_decide_records_run(self):
        client = MagicMock()
        out = await self._run_deception("decide_deception_endpoint", client)
        self.assertEqual(out, {"decision": "observe"})
        values = dict(zip(COLUMNS, self._insert_for(client, "analysis_runs")[1][0]))
        self.assertEqual(values["endpoint"], "deception:decide")
        self.assertEqual(values["attempt_count"], 3)
        # G9: the decision itself is also recorded, as a decision only.
        rec = dict(zip(self._insert_for(client, "deception_actions")[2]["column_names"], self._insert_for(client, "deception_actions")[1][0]))
        self.assertEqual((rec["endpoint"], rec["application_status"], rec["environment_changed"]), ("decide", "NOT_APPLIED", 0))

    async def test_deception_apply_records_run(self):
        client = MagicMock()
        out = await self._run_deception("apply_deception_endpoint", client, dry_run=True)
        self.assertEqual(out, {"applied": False, "dry_run": True})
        values = dict(zip(COLUMNS, self._insert_for(client, "analysis_runs")[1][0]))
        self.assertEqual(values["endpoint"], "deception:apply")
        self._insert_for(client, "deception_actions")  # G9: the outcome is recorded too

    @staticmethod
    def _insert_for(client, table):
        for c in client.insert.call_args_list:
            if c[0][0] == table:
                return (c[0][0], c[0][1], c[1])
        raise AssertionError(f"no insert into {table}: {[c[0][0] for c in client.insert.call_args_list]}")

    async def test_deception_survives_record_failure(self):
        client = MagicMock()
        client.insert.side_effect = RuntimeError("clickhouse down")
        out = await self._run_deception("decide_deception_endpoint", client)
        self.assertEqual(out, {"decision": "observe"})

    def test_ai_analysis_records_forced_cloud_tier(self):
        src = open(os.path.join(REPO, "backend", "api", "main.py"), encoding="utf-8").read()
        self.assertIn('_record_analysis_run("ai-analysis", session_id, res.to_dict(), forced_tier="CLOUD_LLM")', src)

    async def test_record_failure_does_not_break_response(self):
        m = self.m
        client = MagicMock()
        client.insert.side_effect = RuntimeError("down")
        with patch.object(m, "clickhouse_client", client):
            await m._record_analysis_run("orchestrate", "s", dict(ORCH_RESULT))  # must not raise

    def test_ai_analysis_caches_only_validated_cloud(self):
        src = open(os.path.join(REPO, "backend", "api", "main.py"), encoding="utf-8").read()
        self.assertIn('cacheable = res.status == "SUCCESS" and res.executed_tier == "CLOUD_LLM"', src)
        self.assertIn("if cacheable:\n            set_cached_analysis(", src)


if __name__ == "__main__":
    unittest.main()
