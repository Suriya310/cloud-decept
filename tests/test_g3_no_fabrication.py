"""
G3 (dashboard overhaul): no fabricated or inferred values.

- GET /sessions/{id}/summary is read-only (404 when nothing stored, never writes).
- Generation is an explicit POST.
- Canonical assessment never invents confidence, tactics, skill or score.
- Lifecycle is never claimed "active"; labels are evidence labels.
"""
import asyncio
import inspect
import os
import re
import sys
import unittest
from unittest.mock import MagicMock, patch

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "psycopg2", "psycopg2.pool"]:
    sys.modules.setdefault(mod, MagicMock())

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api import main as api_main  # noqa: E402

HTTPException = api_main.HTTPException
MAIN_SRC = open(os.path.join(REPO, "backend", "api", "main.py"), encoding="utf-8").read()


def run(coro):
    return asyncio.run(coro)


def make_pool(rows_by_call):
    """Pool whose cursor.fetchone/fetchall return queued rows; records every SQL statement."""
    executed = []
    cur = MagicMock()
    cur.execute.side_effect = lambda sql, params=None: executed.append(" ".join(str(sql).split()))
    queue = list(rows_by_call)
    cur.fetchone.side_effect = lambda: queue.pop(0) if queue else None
    cur.fetchall.side_effect = lambda: queue.pop(0) if queue else []
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    pool = MagicMock()
    pool.getconn.return_value = conn
    return pool, executed


class TestReadOnlySummary(unittest.TestCase):
    def test_missing_summary_is_404_and_writes_nothing(self):
        pool, executed = make_pool([None])
        with patch.object(api_main, "postgres_pool", pool):
            with self.assertRaises(HTTPException) as ctx:
                run(api_main.read_session_summary("abc123"))
        self.assertEqual(ctx.exception.status_code, 404)
        self.assertEqual(len(executed), 1)
        self.assertTrue(executed[0].upper().startswith("SELECT"))
        for sql in executed:
            self.assertNotRegex(sql.upper(), r"\b(INSERT|UPDATE|DELETE|UPSERT)\b")

    def test_postgres_unavailable_is_503(self):
        with patch.object(api_main, "postgres_pool", None):
            with self.assertRaises(HTTPException) as ctx:
                run(api_main.read_session_summary("abc123"))
        self.assertEqual(ctx.exception.status_code, 503)

    def test_stored_values_returned_without_defaults(self):
        pool, _ = make_pool([("abc123", "", "", None, [], [], None)])
        with patch.object(api_main, "postgres_pool", pool):
            res = run(api_main.read_session_summary("abc123"))
        self.assertEqual(res.intent, "")
        self.assertIsNone(res.created_at)  # never "now"

    def test_get_route_is_read_only_and_generation_is_post(self):
        self.assertRegex(MAIN_SRC, r'@app\.get\("/sessions/\{session_id\}/summary"[^\n]*\)\nasync def read_session_summary')
        self.assertRegex(MAIN_SRC, r'@app\.post\("/sessions/\{session_id\}/summary"[^\n]*\)\nasync def get_session_summary')
        read_src = inspect.getsource(api_main.read_session_summary)
        self.assertNotRegex(read_src.upper(), r"\bINSERT\b")

    def test_case_file_reads_not_generates(self):
        self.assertIn("await read_session_summary(session_id)", MAIN_SRC)


class TestCanonicalAssessmentNoGuesses(unittest.TestCase):
    def _assess(self, rows, sess):
        pool, _ = make_pool(rows)
        with patch.object(api_main, "postgres_pool", pool):
            return run(api_main.get_canonical_assessment_for_session("s1", sess))

    def test_summary_without_skill_has_no_score_or_confidence(self):
        a = self._assess([("s1", "x", "reconnaissance", None, [], [], None), []],
                         {"commands_executed": 3, "credentials_tried": 1})
        self.assertEqual(a.status, "classified")
        self.assertIsNone(a.skill_level)
        self.assertIsNone(a.threat_score)
        self.assertEqual(a.threat_level, "unclassified")
        self.assertIsNone(a.confidence)
        self.assertEqual(a.tactics, [])  # no ["Discovery"] fallback

    def test_summary_with_skill_derives_score_without_confidence(self):
        a = self._assess([("s1", "x", "reconnaissance", 6, ["T1082"], [], None), [("T1082", "Discovery")]],
                         {"commands_executed": 3, "credentials_tried": 1})
        self.assertEqual((a.skill_level, a.threat_score, a.threat_level), (6, 60, "high"))
        self.assertEqual(a.tactics, ["Discovery"])  # stored tactic only
        self.assertIsNone(a.confidence)

    def test_no_summary_skill_zero_is_unscored(self):
        a = self._assess([None, []], {"commands_executed": 2, "credentials_tried": 0,
                                      "intent": "reconnaissance", "skill_level": 0})
        self.assertIsNone(a.skill_level)
        self.assertIsNone(a.threat_score)
        self.assertEqual(a.threat_level, "unclassified")

    def test_not_analyzed_has_null_scores(self):
        a = self._assess([None, []], {"commands_executed": 1, "credentials_tried": 0})
        self.assertEqual(a.status, "not_analyzed")
        self.assertIsNone(a.skill_level)
        self.assertIsNone(a.threat_score)

    def test_no_hardcoded_confidence_in_source(self):
        src = inspect.getsource(api_main.get_canonical_assessment_for_session)
        self.assertNotRegex(src, r"confidence=0\.\d")
        self.assertNotIn('or ["Discovery"]', src)


class TestEvidenceLabels(unittest.TestCase):
    def test_lifecycle_never_claims_active(self):
        self.assertNotRegex(MAIN_SRC, r'\["lifecycle_status"\]\s*=\s*"active"')
        self.assertIn('"no_close_recorded"', MAIN_SRC)

    def test_shell_and_auth_labels(self):
        self.assertNotRegex(MAIN_SRC, r'"granted" if cmd_c > 0')
        self.assertNotRegex(MAIN_SRC, r'\["auth_outcome"\]\s*=\s*"incomplete"')

    def test_case_file_timeline_has_no_invented_values(self):
        for phrase in ["Interactive Shell Granted", "terminated session cleanly", "Socket timeout",
                       '"system discovery"', "Attacker attempting", "sustained passively",
                       'str(c.get("exit_code", 0))']:
            self.assertNotIn(phrase, MAIN_SRC, phrase)

    def test_models_allow_null_scores(self):
        fa = api_main.FinalAssessment()
        self.assertIsNone(fa.confidence)
        self.assertIsNone(fa.skill_level)
        self.assertIsNone(fa.threat_score)


if __name__ == "__main__":
    unittest.main()
