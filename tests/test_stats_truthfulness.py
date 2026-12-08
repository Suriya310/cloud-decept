"""
G1 (dashboard overhaul): /stats truthfulness, shared source classification,
and identifier validation before SQL interpolation.
"""
import asyncio
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "psycopg2", "psycopg2.pool"]:
    sys.modules.setdefault(mod, MagicMock())

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api import source_classification as srccls  # noqa: E402
from backend.api import main as api_main  # noqa: E402

# Other test modules may replace fastapi with a mock before main is imported;
# use whatever HTTPException main itself raises.
HTTPException = api_main.HTTPException


def run(coro):
    return asyncio.run(coro)


class TestSourceClassification(unittest.TestCase):
    def test_categories(self):
        c = srccls.classify_source
        self.assertEqual(c("47.84.5.135", "4f943b266729"), "external")
        self.assertEqual(c("172.105.92.47", "x1"), "external")        # public Linode range, not RFC1918
        self.assertEqual(c("172.18.0.17", "a3ef2072eae5"), "internal")  # docker bridge
        self.assertEqual(c("172.31.255.1", "x"), "internal")
        self.assertEqual(c("10.10.10.10", "x"), "internal")
        self.assertEqual(c("127.0.0.1", "x"), "internal")
        self.assertEqual(c("100.64.1.1", "x"), "internal")
        self.assertEqual(c("129.146.167.2", "x"), "internal")           # this server
        self.assertEqual(c("198.51.100.22", "abc"), "synthetic")        # RFC 5737
        self.assertEqual(c("203.0.113.5", "abc"), "synthetic")
        self.assertEqual(c("1.2.3.4", "story-a-9707d005efc0"), "synthetic")
        self.assertEqual(c("1.2.3.4", "e2e-rule-final"), "synthetic")
        self.assertEqual(c("", "abc"), "orphan")

    def test_story_a_is_a_shared_synthetic_prefix(self):
        self.assertIn("story-a", srccls.SYNTHETIC_SESSION_PREFIXES)
        self.assertIs(api_main.SYNTHETIC_SESSION_PREFIXES, srccls.SYNTHETIC_SESSION_PREFIXES)

    def test_sql_never_uses_throwing_ip_functions(self):
        sql = srccls.session_category_sql()
        # isIPAddressInRange raises on malformed strings; range math on toIPv4OrZero does not
        self.assertNotIn("isIPAddressInRange", sql)
        self.assertIn("toIPv4OrZero", sql)
        for p in srccls.SYNTHETIC_SESSION_PREFIXES:
            self.assertIn(f"startsWith(session_id, '{p}')", sql)

    def test_identifier_validators(self):
        self.assertTrue(srccls.is_valid_session_id("story-a-9707d005efc0"))
        self.assertTrue(srccls.is_valid_session_id("final-e2e-1788125672"))
        self.assertFalse(srccls.is_valid_session_id("x' OR 1=1 --"))
        self.assertFalse(srccls.is_valid_session_id(""))
        self.assertFalse(srccls.is_valid_session_id("a" * 200))
        self.assertTrue(srccls.is_valid_ip("47.84.5.135"))
        self.assertFalse(srccls.is_valid_ip("47.84.5.135' --"))


class TestPathValidation(unittest.TestCase):
    def _req(self, **params):
        return SimpleNamespace(path_params=params)

    def test_rejects_injection_in_path_session_id(self):
        with self.assertRaises(HTTPException) as cm:
            run(api_main.validate_path_identifiers(self._req(session_id="abc' OR '1'='1")))
        self.assertEqual(cm.exception.status_code, 400)

    def test_rejects_bad_attacker_ip_and_technique(self):
        with self.assertRaises(HTTPException):
            run(api_main.validate_path_identifiers(self._req(attacker_ip="1.2.3.4'--")))
        with self.assertRaises(HTTPException):
            run(api_main.validate_path_identifiers(self._req(technique_id="T1082'; DROP")))

    def test_accepts_real_identifiers(self):
        run(api_main.validate_path_identifiers(self._req(session_id="3de30cd4df6f")))
        run(api_main.validate_path_identifiers(self._req(session_id="story-a-9707d005efc0")))
        run(api_main.validate_path_identifiers(self._req(attacker_ip="120.76.179.221")))
        run(api_main.validate_path_identifiers(self._req(technique_id="T1059.004")))

    def test_dependency_is_registered_app_wide(self):
        with open(os.path.join(REPO, "backend", "api", "main.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("dependencies=[Depends(validate_path_identifiers)]", src)
        # When the real FastAPI is loaded (not mocked by another test module), check the live router too
        router_deps = getattr(getattr(api_main.app, "router", None), "dependencies", None)
        if isinstance(router_deps, list):
            self.assertIn(api_main.validate_path_identifiers, [d.dependency for d in router_deps])


class TestListSessionsInputs(unittest.TestCase):
    def test_bad_attacker_ip_is_400_and_never_queried(self):
        with patch.object(api_main, "run_ch_query") as q:
            with self.assertRaises(HTTPException) as cm:
                run(api_main.list_sessions(limit=10, offset=0, intent=None, min_skill_level=None, hours=None,
                                           attacker_ip="1.1.1.1' OR 1=1 --", session_id=None,
                                           has_commands=None, auth_success=None))
            self.assertEqual(cm.exception.status_code, 400)
            q.assert_not_called()

    def test_intent_is_escaped(self):
        captured = []

        async def fake_query(sql):
            captured.append(sql)
            return SimpleNamespace(named_results=lambda: [])

        with patch.object(api_main, "run_ch_query", side_effect=fake_query):
            run(api_main.list_sessions(limit=10, offset=0, intent="x' OR '1'='1", min_skill_level=None, hours=24,
                                       attacker_ip=None, session_id=None, has_commands=None, auth_success=None))
        self.assertTrue(captured)
        self.assertIn("intent = 'x\\' OR \\'1\\'=\\'1'", captured[0])


class FakeCH:
    """Answers /stats queries by recognising each one; records the SQL it saw."""

    def __init__(self, fail_on=None):
        self.seen = []
        self.fail_on = fail_on

    def _rows(self, sql):
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError("simulated ClickHouse failure")
        if "AS recent_external_attackers" in sql:
            return [dict(total_sessions=1000, external_sessions=990, internal_sessions=4, synthetic_sessions=6,
                         orphan_sessions=0, external_attackers=50, recent_external_sessions=990,
                         recent_external_attackers=50)]
        if "FROM clouddecept.commands c\n        LEFT JOIN" in sql:
            return [dict(category="external", events=70, sessions=9, recent_events=70),
                    dict(category="synthetic", events=25, sessions=3, recent_events=25),
                    dict(category="internal", events=4, sessions=1, recent_events=4),
                    dict(category="no_session_row", events=1, sessions=1, recent_events=1)]
        if "FROM clouddecept.auth_attempts a" in sql:
            return [dict(category="external", events=800, accepted_events=12, sessions=700, accepted_sessions=11),
                    dict(category="synthetic", events=5, accepted_events=1, sessions=2, accepted_sessions=1),
                    dict(category="no_session_row", events=40, accepted_events=0, sessions=40, accepted_sessions=0)]
        if "max(skill_level)" in sql:
            return [dict(lvl=4, cnt=3), dict(lvl=1, cnt=20), dict(lvl=0, cnt=977)]
        return []

    async def query(self, sql):
        self.seen.append(sql)
        rows = self._rows(sql)
        return SimpleNamespace(named_results=lambda: rows)

    async def command(self, sql):
        self.seen.append(sql)
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError("simulated ClickHouse failure")
        return 12


class TestStatsComputation(unittest.TestCase):
    def setUp(self):
        api_main._stats_cache.clear()
        api_main._stats_refreshing.clear()

    def _compute(self, ch):
        with patch.object(api_main, "run_ch_query", side_effect=ch.query), \
             patch.object(api_main, "run_ch_command", side_effect=ch.command), \
             patch.object(api_main, "postgres_pool", None), \
             patch.object(api_main, "redis_client", None):
            return run(api_main._compute_stats(87600))

    def test_auth_totals_come_from_distinct_events_not_constants(self):
        res = self._compute(FakeCH())
        self.assertEqual(res.auth_outcomes.total_attempts, 800)
        self.assertEqual(res.auth_outcomes.accepted_attempts, 12)
        self.assertEqual(res.auth_outcomes.rejected_attempts, 788)
        self.assertEqual(res.data_integrity.total_auth_attempts_raw, 845)
        self.assertEqual(res.data_integrity.orphan_auth_attempts, 40)
        self.assertTrue(res.data_integrity.auth_formula_balanced)
        self.assertTrue(res.data_integrity.formula_balanced)
        self.assertEqual(res.metric_errors, [])

    def test_no_hardcoded_auth_numbers_in_source(self):
        with open(os.path.join(REPO, "backend", "api", "main.py"), encoding="utf-8") as fh:
            src = fh.read()
        for magic in ("272009624", "1243768", "52328298", "172978"):
            self.assertNotIn(magic, src)

    def test_interactive_sessions_come_from_command_evidence(self):
        res = self._compute(FakeCH())
        self.assertEqual(res.interactive_sessions, 9)
        self.assertEqual(res.external_commands, 70)
        self.assertEqual(res.total_commands, 100)
        self.assertEqual(res.data_integrity.orphan_commands, 1)

    def test_threat_distribution_is_in_session_units(self):
        res = self._compute(FakeCH())
        by = {d["level"]: d["count"] for d in res.threat_distribution}
        self.assertEqual(by["Critical"], 3)
        self.assertEqual(by["Low"], 20)
        self.assertEqual(by["Unclassified"], 1000 - 23)
        self.assertEqual(res.threat_distribution_source, "clickhouse_skill_level_per_session")

    def test_every_attacker_metric_uses_the_shared_classifier(self):
        ch = FakeCH()
        self._compute(ch)
        ext_sql = srccls.external_condition_sql()
        for marker in ("GROUP BY intent_norm", "GROUP BY country", "GROUP BY hour_dt", "toDate(start_time) AS day"):
            sql = next(s for s in ch.seen if marker in s)
            self.assertIn(ext_sql, sql, marker)
        totals_sql = next(s for s in ch.seen if "AS recent_external_attackers" in s)
        self.assertIn(srccls.session_category_sql(), totals_sql)
        self.assertIn("GROUP BY session_id", totals_sql)  # classified once per session, not per duplicate row
        # the old partial exclusion list is gone
        self.assertFalse(any("NOT IN ('172.18.0.1', '129.146.167.2', '127.0.0.1')" in s for s in ch.seen))

    def test_failed_metric_is_reported_not_silently_zero_and_not_cached(self):
        ch = FakeCH(fail_on="FROM clouddecept.auth_attempts a")
        with patch.object(api_main, "run_ch_query", side_effect=ch.query), \
             patch.object(api_main, "run_ch_command", side_effect=ch.command), \
             patch.object(api_main, "postgres_pool", None), \
             patch.object(api_main, "redis_client", None), \
             patch.object(api_main, "STATS_CACHE_TTL_SECONDS", 60):
            res = run(api_main.get_stats(hours=87600))
        self.assertIn("auth_by_category", res.metric_errors)
        self.assertNotIn(87600, api_main._stats_cache)

    def test_cache_serves_repeat_calls_with_age(self):
        ch = FakeCH()
        with patch.object(api_main, "run_ch_query", side_effect=ch.query), \
             patch.object(api_main, "run_ch_command", side_effect=ch.command), \
             patch.object(api_main, "postgres_pool", None), \
             patch.object(api_main, "redis_client", None), \
             patch.object(api_main, "STATS_CACHE_TTL_SECONDS", 60):
            first = run(api_main.get_stats(hours=24))
            n = len(ch.seen)
            second = run(api_main.get_stats(hours=24))
        self.assertEqual(len(ch.seen), n)  # no new queries
        self.assertEqual(first.generated_at, second.generated_at)
        self.assertEqual(second.cache_ttl_seconds, 60)

    def test_stale_cache_is_served_while_refreshing(self):
        ch = FakeCH()
        old = api_main.StatsResponse(total_sessions=1, total_commands=1, unique_attackers=1, recent_sessions=1,
                                     recent_commands=1, recent_unique_attackers=1, active_sessions=0, top_intents=[],
                                     top_countries=[], threat_distribution=[], sessions_per_hour=[],
                                     commands_per_day=[], generated_at="old")
        import time as _t
        api_main._stats_cache[24] = (_t.monotonic() - 120, old)
        api_main._stats_refreshing.clear()

        async def call():
            res = await api_main.get_stats(hours=24)
            started = 24 in api_main._stats_refreshing
            await api_main._stats_refreshing[24]
            return res, started

        with patch.object(api_main, "run_ch_query", side_effect=ch.query), \
             patch.object(api_main, "run_ch_command", side_effect=ch.command), \
             patch.object(api_main, "postgres_pool", None), \
             patch.object(api_main, "redis_client", None), \
             patch.object(api_main, "STATS_CACHE_TTL_SECONDS", 60), \
             patch.object(api_main, "STATS_MAX_STALE_SECONDS", 600):
            res, started = run(call())
        self.assertEqual(res.generated_at, "old")          # answered immediately from cache
        self.assertGreaterEqual(res.cache_age_seconds, 120)  # and says how old it is
        self.assertTrue(started)
        self.assertNotEqual(api_main._stats_cache[24][1].generated_at, "old")  # refreshed in background

    def test_active_sessions_source_is_labelled(self):
        res = self._compute(FakeCH())
        # redis unavailable; fake heuristic scalar returns 12
        self.assertEqual(res.active_sessions, 12)
        self.assertEqual(res.active_sessions_source, "clickhouse_unclosed_last_hour_estimate")


if __name__ == "__main__":
    unittest.main()
