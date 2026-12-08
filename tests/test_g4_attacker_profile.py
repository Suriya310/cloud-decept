"""
G4 (dashboard overhaul): attacker profile endpoint.

- "unknown activity" and similar intents are NOT counted as classified (audit H9).
- The per-session intent comes only from rows carrying a real intent, never any(intent).
- Failed sub-queries are reported in metric_errors instead of silently showing 0.
- The IP is validated before any query.
"""
import asyncio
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


AGG_ROW = {
    "attacker_ip": "47.84.5.135", "country": "SG", "unique_sessions": 25544,
    "first_seen": None, "last_seen": None, "max_skill_level": 0,
    "classified_sessions": 0, "unknown_sessions": 25516, "unclassified_sessions": 28, "primary_intent": "",
}


class TestAttackerProfile(unittest.TestCase):
    def _run(self, fail_on=()):
        seen = []

        async def fake(sql, *a, **k):
            s = " ".join(str(sql).split())
            seen.append(s)
            for marker in fail_on:
                if marker in s:
                    raise RuntimeError("ClickHouse down")
            if "AS s GROUP BY s.attacker_ip" in s:
                return result([AGG_ROW])
            if "cls_intent AS intent" in s:
                return result([])
            if "total_commands" in s:
                return result([{"total_commands": 3, "sessions_with_commands": 1}])
            if "total_auth" in s:
                return result([{"total_auth": 10, "succ_auth": 1, "succ_sessions": 1}])
            return result([])

        with patch.object(api_main, "run_ch_query", side_effect=fake):
            out = run(api_main.get_attacker_detail("47.84.5.135"))
        return out, seen

    def test_unknown_activity_not_classified(self):
        out, seen = self._run()
        agg = next(s for s in seen if "AS s GROUP BY s.attacker_ip" in s)
        self.assertIn("'unknown activity'", agg)
        self.assertIn("anyIf(", agg)
        self.assertNotIn("any(intent)", agg)
        self.assertEqual(out.classified_sessions, 0)
        self.assertEqual(out.unknown_sessions, 25516)
        self.assertEqual(out.primary_intent, "")
        self.assertIsNone(out.max_skill_level)  # 0 = not scored
        self.assertEqual(out.metric_errors, [])
        self.assertTrue(out.classification_note)

    def test_failed_subquery_is_reported(self):
        out, _ = self._run(fail_on=("total_commands",))
        self.assertIn("commands", out.metric_errors)
        out, _ = self._run(fail_on=("total_auth",))
        self.assertIn("auth", out.metric_errors)

    def test_invalid_ip_rejected_before_query(self):
        with patch.object(api_main, "run_ch_query") as q:
            with self.assertRaises(HTTPException) as ctx:
                run(api_main.get_attacker_detail("1.2.3.4' OR 1=1 --"))
        self.assertEqual(ctx.exception.status_code, 400)
        q.assert_not_called()

    def test_unknown_source_is_404(self):
        async def empty(sql, *a, **k):
            return result([])
        with patch.object(api_main, "run_ch_query", side_effect=empty):
            with self.assertRaises(HTTPException) as ctx:
                run(api_main.get_attacker_detail("203.0.113.9"))
        self.assertEqual(ctx.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
