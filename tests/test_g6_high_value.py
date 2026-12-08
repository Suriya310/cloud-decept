"""
G6 (dashboard overhaul): High-Value Incidents over the whole dataset (audit H1).

- Candidates come from server-side explorer queries over every external session in the
  window, not from the most recent N sessions.
- Each rule reports its exact total and a filter set that reproduces it in the explorer.
- Every listed session carries the reasons it qualifies.
- Ranking: commands, then stored skill, then most recent; it is not a severity score.
- Failures propagate (no silently empty panel); degraded answers are not cached.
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
from backend.api import session_explorer as sessexp  # noqa: E402

HTTPException = api_main.HTTPException


def run(coro):
    return asyncio.run(coro)


def item(sid, cmds, skill, start, auth="accepted", sev=None):
    return {
        "session_id": sid, "start_time": start, "attacker_ip": "203.0.113.5", "country": "SG",
        "command_count": cmds, "skill_level": skill, "auth_outcome": auth, "severity": sev,
        "intent": "", "source_category": "external",
    }


class TestExplorerAdditions(unittest.TestCase):
    def test_min_skill_validated_and_applied(self):
        for bad in ("0", "11", "-1", "x"):
            with self.assertRaises(sessexp.ExplorerValidationError):
                sessexp.parse_filters({"min_skill": bad})
        f = sessexp.parse_filters({"min_skill": "4"})
        sql = " ".join(sessexp.build_explorer_sql(f).split())
        self.assertIn("skill_level >= 4", sql)
        self.assertEqual(f.active().get("min_skill"), 4)

    def test_triage_sort_is_multi_key(self):
        f = sessexp.parse_filters({"sort": "triage", "order": "desc"})
        sql = " ".join(sessexp.build_explorer_sql(f).split())
        self.assertIn("ORDER BY command_count DESC, skill_level DESC, start_time DESC, session_id DESC", sql)


class TestHighValue(unittest.TestCase):
    def setUp(self):
        api_main._HIGH_VALUE_CACHE.clear()

    def _patched(self, by_rule, degraded=()):
        calls = []

        async def fake(params, paginate=True, max_limit=500):
            calls.append(dict(params))
            if params.get("has_commands") == "true":
                items, total = by_rule["command_evidence"]
            else:
                items, total = by_rule["accepted_auth_high_skill"]
            return MagicMock(), list(items), total, list(degraded)

        return patch.object(api_main, "_explorer_query", side_effect=fake), calls

    def test_whole_dataset_rules_totals_reasons_and_order(self):
        by_rule = {
            "command_evidence": ([item("a1", 50, 3, "2026-10-01 00:00:00", sev="critical"),
                                  item("a2", 40, 5, "2026-11-01 00:00:00")], 927),
            "accepted_auth_high_skill": ([item("b1", 0, 9, "2026-12-01 00:00:00")], 1),
        }
        p, calls = self._patched(by_rule)
        with p:
            out = run(api_main.high_value_incidents(hours=87600, limit=8))
        # every query is external-only, triage-sorted, and has no time bound for all-time
        self.assertEqual(len(calls), 2)
        for c in calls:
            self.assertEqual(c["source"], "external")
            self.assertEqual(c["sort"], "triage")
            self.assertNotIn("start_from", c)
        self.assertEqual(out["total_qualifying"], 928)
        self.assertEqual([r["total"] for r in out["rules"]], [927, 1])
        rule_b = out["rules"][1]["view_params"]
        self.assertEqual(rule_b["min_skill"], str(api_main.HIGH_VALUE_MIN_SKILL))
        self.assertEqual(rule_b["auth"], "accepted")
        self.assertNotIn("limit", rule_b)
        self.assertEqual([i["session_id"] for i in out["items"]], ["a1", "a2", "b1"])
        a1 = out["items"][0]
        self.assertIn("50 command events recorded", a1["reasons"])
        self.assertIn("authentication accepted", a1["reasons"])
        self.assertIn("stored severity critical", a1["reasons"])
        self.assertEqual(a1["matched_rule"], "command_evidence")
        self.assertTrue(out["note"])
        self.assertEqual(out["cache_age_seconds"], 0)

    def test_window_sets_start_from(self):
        p, calls = self._patched({"command_evidence": ([], 0), "accepted_auth_high_skill": ([], 0)})
        with p:
            out = run(api_main.high_value_incidents(hours=24, limit=4))
        self.assertTrue(all("start_from" in c for c in calls))
        self.assertEqual(out["items"], [])
        self.assertEqual(out["total_qualifying"], 0)

    def test_cache_hit_skips_queries_and_reports_age(self):
        by_rule = {"command_evidence": ([item("a1", 2, 0, "2026-10-01 00:00:00")], 1),
                   "accepted_auth_high_skill": ([], 0)}
        p, calls = self._patched(by_rule)
        with p:
            run(api_main.high_value_incidents(hours=87600, limit=8))
            out = run(api_main.high_value_incidents(hours=87600, limit=8))
        self.assertEqual(len(calls), 2)  # second call served from cache
        self.assertIn("cache_age_seconds", out)

    def test_degraded_answer_not_cached(self):
        by_rule = {"command_evidence": ([], 0), "accepted_auth_high_skill": ([], 0)}
        p, calls = self._patched(by_rule, degraded=("severity_unavailable",))
        with p:
            out = run(api_main.high_value_incidents(hours=87600, limit=8))
            run(api_main.high_value_incidents(hours=87600, limit=8))
        self.assertEqual(out["degraded"], ["severity_unavailable"])
        self.assertEqual(len(calls), 4)

    def test_query_failure_propagates(self):
        async def boom(params, paginate=True, max_limit=500):
            raise HTTPException(status_code=502, detail="Session query failed")

        with patch.object(api_main, "_explorer_query", side_effect=boom):
            with self.assertRaises(HTTPException) as ctx:
                run(api_main.high_value_incidents(hours=87600, limit=8))
        self.assertEqual(ctx.exception.status_code, 502)


if __name__ == "__main__":
    unittest.main()
