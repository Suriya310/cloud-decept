"""
G5 (dashboard overhaul): case-file provenance.

- GET /sessions/{id}/analysis-runs returns recorded executions read-only, newest first, capped,
  with an exact total and truncation flag; raw model outputs are never returned (size only).
- A failed history query is a 502, never an empty "no runs" list.
- Invalid session ids are rejected before any query.
- Evidence fingerprints carry an interpretation that does not claim the events are true.
"""
import asyncio
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "psycopg2", "psycopg2.pool"]:
    sys.modules.setdefault(mod, MagicMock())

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api import main as api_main  # noqa: E402

HTTPException = api_main.HTTPException


def run(coro):
    return asyncio.run(coro)


def result(rows):
    r = MagicMock()
    r.named_results.return_value = iter(list(rows))
    return r


RUN_ROW = {
    "run_id": "r-1", "executed_at": "2026-12-08 10:00:00", "endpoint": "ai-analysis",
    "initial_tier": "T2", "final_tier": "T0", "final_status": "FALLBACK_RULE_BASED",
    "orchestration_reason": "complexity", "final_provider": "rule_engine", "final_model": "",
    "fallback_reason": "provider 429", "forensic_evidence_hash": "a" * 64, "analysis_context_hash": "b" * 64,
    "validation_version": "fov-v1", "attempt_count": 2,
    "attempts": json.dumps([{"provider": "gemini", "error": "429"}]),
    "final_analysis": json.dumps({"incident_summary": "x"}),
    "raw_model_outputs": "SECRET RAW OUTPUT", "raw_len": 17, "latency_ms": 812.5, "total_runs": 3,
}


class TestAnalysisRuns(unittest.TestCase):
    def test_shape_and_no_raw_outputs(self):
        seen = []

        async def fake(sql, *a, **k):
            seen.append(" ".join(str(sql).split()))
            return result([RUN_ROW])

        with patch.object(api_main, "run_ch_query", side_effect=fake):
            out = run(api_main.get_session_analysis_runs("3de30cd4df6f"))
        self.assertEqual(len(seen), 1)
        self.assertIn("FROM clouddecept.analysis_runs", seen[0])
        self.assertIn("ORDER BY executed_at DESC", seen[0])
        self.assertIn(f"LIMIT {api_main.ANALYSIS_RUNS_MAX}", seen[0])
        self.assertIn("count() OVER ()", seen[0])
        self.assertNotIn(" FINAL", seen[0])  # MergeTree: no FINAL
        self.assertNotIn("raw_model_outputs,", seen[0])  # only length() of raw outputs is read
        self.assertEqual(out["total_runs"], 3)
        self.assertEqual(out["returned"], 1)
        self.assertTrue(out["truncated"])
        run0 = out["runs"][0]
        self.assertEqual(run0["final_status"], "FALLBACK_RULE_BASED")
        self.assertEqual(run0["fallback_reason"], "provider 429")
        self.assertIsNone(run0["model"])  # empty string is "not recorded", not a model name
        self.assertEqual(run0["attempts"], [{"provider": "gemini", "error": "429"}])
        self.assertEqual(run0["raw_model_output_bytes"], 17)
        self.assertNotIn("SECRET RAW OUTPUT", json.dumps(out))
        self.assertEqual(out["recorded_since"], "2026-12-08")
        self.assertTrue(out["note"])

    def test_no_runs_is_empty_not_error(self):
        async def empty(sql, *a, **k):
            return result([])

        with patch.object(api_main, "run_ch_query", side_effect=empty):
            out = run(api_main.get_session_analysis_runs("abcdef123456"))
        self.assertEqual(out["total_runs"], 0)
        self.assertEqual(out["runs"], [])
        self.assertFalse(out["truncated"])

    def test_query_failure_is_502(self):
        async def boom(sql, *a, **k):
            raise RuntimeError("ClickHouse down")

        with patch.object(api_main, "run_ch_query", side_effect=boom):
            with self.assertRaises(HTTPException) as ctx:
                run(api_main.get_session_analysis_runs("abcdef123456"))
        self.assertEqual(ctx.exception.status_code, 502)

    def test_invalid_session_id_rejected_before_query(self):
        with patch.object(api_main, "run_ch_query") as q:
            with self.assertRaises(HTTPException) as ctx:
                run(api_main.get_session_analysis_runs("abc' OR 1=1 --"))
        self.assertEqual(ctx.exception.status_code, 400)
        q.assert_not_called()

    def test_unparseable_json_is_kept_not_dropped(self):
        self.assertEqual(api_main._parse_json_field("{not json"), {"unparsed": "{not json"})
        self.assertIsNone(api_main._parse_json_field(""))


class TestEvidenceInterpretation(unittest.TestCase):
    def test_interpretation_does_not_claim_truth(self):
        text = api_main.EVIDENCE_HASH_INTERPRETATION.lower()
        self.assertIn("does not prove", text)
        self.assertNotIn("forensic truth", text)

    def test_evidence_integrity_carries_interpretation(self):
        fake_case = {
            "commands": [1, 2], "forensic_evidence_hash": "c" * 64, "analysis_context_hash": "d" * 64,
            "scoring_version": "bcs-v1.1", "analysis_routing": {"routing_version": "har-v1"},
        }

        async def fake_case_file(sid):
            return fake_case

        with patch.object(api_main, "get_session_case_file", side_effect=fake_case_file):
            out = run(api_main.get_session_evidence_integrity("abcdef123456"))
        self.assertEqual(out["interpretation"], api_main.EVIDENCE_HASH_INTERPRETATION)
        self.assertEqual(out["command_count"], 2)


if __name__ == "__main__":
    unittest.main()
