"""
G2 (dashboard overhaul): session explorer - distinct-session pagination with exact
totals, evidence-based filters, validated inputs, honest export.
"""
import asyncio
import os
import sys
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "psycopg2", "psycopg2.pool"]:
    sys.modules.setdefault(mod, MagicMock())

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api import session_explorer as se  # noqa: E402
from backend.api import main as api_main  # noqa: E402

HTTPException = api_main.HTTPException  # real or the mock another test module installed


def run(coro):
    return asyncio.run(coro)


class TestParseFilters(unittest.TestCase):
    def test_defaults(self):
        f = se.parse_filters({})
        self.assertEqual((f.limit, f.offset, f.sort, f.order, f.source), (50, 0, "start_time", "desc", "all"))
        self.assertEqual(f.active(), {})

    def test_rejects_injection_and_bad_values(self):
        bad = [
            {"attacker_ip": "1.2.3.4' OR 1=1 --"},
            {"session_id": "abc' OR '1'='1"},
            {"country": "C N"},
            {"sort": "start_time; DROP TABLE x"},
            {"order": "sideways"},
            {"limit": "501"},
            {"limit": "0"},
            {"offset": "-1"},
            {"auth": "maybe"},
            {"source": "everything"},
            {"start_from": "yesterday"},
            {"start_from": "2026-12-08", "start_to": "2026-12-01"},
            {"has_commands": "perhaps"},
            {"command": "x" * 201},
            {"tier": "QUANTUM"},
        ]
        for p in bad:
            with self.assertRaises(se.ExplorerValidationError, msg=str(p)):
                se.parse_filters(p)

    def test_timezone_is_normalised_to_utc(self):
        f = se.parse_filters({"start_from": "2026-12-08T10:00:00+05:30"})
        self.assertEqual(f.start_from, "2026-12-08 04:30:00")

    def test_active_filters_listed(self):
        f = se.parse_filters({"attacker_ip": "47.84.5.135", "has_commands": "true", "source": "external"})
        self.assertEqual(f.active(), {"attacker_ip": "47.84.5.135", "has_commands": True, "source": "external"})


class TestBuildSql(unittest.TestCase):
    def sql(self, **p):
        return se.build_explorer_sql(se.parse_filters({k: str(v) for k, v in p.items()}))

    def test_pages_distinct_sessions_with_exact_total(self):
        s = self.sql(limit=500, offset=25500)
        self.assertIn("GROUP BY session_id", s)
        self.assertIn("count() OVER () AS total_count", s)
        self.assertIn("LIMIT 500 OFFSET 25500", s)
        self.assertIn("session_id DESC", s)  # deterministic tie-break

    def test_aggregate_aliases_do_not_shadow_columns(self):
        s = self.sql(attacker_ip="47.84.5.135")
        self.assertIn("any(attacker_ip) AS s_ip", s)
        self.assertNotIn("AS attacker_ip,\n                   any(country)", s)
        self.assertIn("attacker_ip = '47.84.5.135'", s)

    def test_has_commands_uses_command_evidence(self):
        s = self.sql(has_commands="true")
        self.assertIn("command_count > 0", s)
        self.assertIn("uniqExact(event_id) AS n\n            FROM clouddecept.commands", s)
        self.assertNotIn("commands_executed", s)
        self.assertNotIn("auth_success_events > 0", s)  # not inferred from authentication

    def test_auth_filters_use_auth_events(self):
        self.assertIn("auth_success_events > 0", self.sql(auth="accepted"))
        self.assertIn("auth_attempts > 0 AND auth_success_events = 0", self.sql(auth="rejected"))
        self.assertIn("auth_attempts = 0", self.sql(auth="no_auth_events"))

    def test_command_search_is_escaped_and_not_a_like_pattern(self):
        s = self.sql(command="cat /etc/passwd' OR '1'='1 %_")
        self.assertIn("positionCaseInsensitiveUTF8(command, 'cat /etc/passwd\\' OR \\'1\\'=\\'1 %_')", s)
        self.assertNotIn(" LIKE ", s)

    def test_source_filter_and_classifier(self):
        s = self.sql(source="external")
        self.assertIn("source_category = 'external'", s)

    def test_severity_lists_are_sanitised(self):
        f = se.parse_filters({"severity": "unassessed"})
        s = se.build_explorer_sql(f, severity_ids=["abc123", "bad' OR 1=1"])
        self.assertIn("s.session_id NOT IN ('abc123')", s)
        f = se.parse_filters({"severity": "critical"})
        s = se.build_explorer_sql(f, severity_ids=[])
        self.assertIn("s.session_id IN ('')", s)  # nothing matches, rather than everything

    def test_export_is_unpaginated(self):
        f = se.parse_filters({})
        self.assertNotIn("LIMIT", se.build_explorer_sql(f, paginate=False).split("ORDER BY")[-1])


class TestShapeItem(unittest.TestCase):
    def row(self, **kw):
        base = dict(session_id="s1", start_time=datetime(2026, 12, 1), end_time=datetime(2026, 12, 1),
                    duration_seconds=0, attacker_ip="1.2.3.4", country="CN", protocol="ssh",
                    source_category="external", command_count=0, auth_attempts=0, auth_success_events=0,
                    latest_tier="", latest_status="", latest_run_at=None, intent="", skill_level=0,
                    disconnection_reason="")
        base.update(kw)
        return base

    def test_auth_outcome_labels_follow_evidence(self):
        self.assertEqual(se.shape_item(self.row(auth_attempts=3, auth_success_events=1), {}, set())["auth_outcome"], "accepted")
        self.assertEqual(se.shape_item(self.row(auth_attempts=3), {}, set())["auth_outcome"], "rejected")
        # commands without any recorded auth success are NOT relabelled as accepted / shell granted
        item = se.shape_item(self.row(command_count=5), {}, set())
        self.assertEqual(item["auth_outcome"], "no_auth_events")
        self.assertNotIn("shell_status", item)

    def test_lifecycle_and_ai_status(self):
        self.assertEqual(se.shape_item(self.row(), {}, set())["lifecycle_status"], "no_close_recorded")
        self.assertEqual(se.shape_item(self.row(disconnection_reason="client"), {}, set())["lifecycle_status"], "closed")
        self.assertEqual(se.shape_item(self.row(), {}, {"s1"})["ai_status"], "summary_only")
        it = se.shape_item(self.row(latest_tier="CLOUD_LLM", latest_status="SUCCESS"), {"s1": "high"}, set())
        self.assertEqual((it["ai_status"], it["latest_analysis_tier"], it["severity"]), ("recorded_run", "CLOUD_LLM", "high"))


class FakeCH:
    def __init__(self, rows_by_marker=None, fail=False):
        self.seen = []
        self.rows_by_marker = rows_by_marker or {}
        self.fail = fail

    async def query(self, sql):
        self.seen.append(sql)
        if self.fail:
            raise RuntimeError("ClickHouse down")
        for marker, rows in self.rows_by_marker.items():
            if marker in sql:
                return SimpleNamespace(named_results=lambda r=rows: r)
        return SimpleNamespace(named_results=lambda: [])


def explorer_row(sid, total):
    return dict(session_id=sid, start_time=datetime(2026, 12, 1), end_time=datetime(2026, 12, 1, 0, 1),
                duration_seconds=60, attacker_ip="47.84.5.135", country="SG", protocol="ssh",
                source_category="external", command_count=0, auth_attempts=1, auth_success_events=0,
                latest_tier="", latest_status="", latest_run_at=None, intent="", skill_level=0,
                disconnection_reason="", total_count=total)


class TestExplorerEndpoint(unittest.TestCase):
    def call(self, params, ch, pg=({}, set())):
        req = SimpleNamespace(query_params=params)
        with patch.object(api_main, "run_ch_query", side_effect=ch.query), \
             patch.object(api_main, "_pg_assessment_maps", return_value=pg):
            return run(api_main.explore_sessions(req))

    def test_total_comes_from_query_not_page_length(self):
        ch = FakeCH({"LIMIT 2 OFFSET 0": [explorer_row("a", 25544), explorer_row("b", 25544)]})
        res = self.call({"attacker_ip": "47.84.5.135", "limit": "2"}, ch)
        self.assertEqual(res["total"], 25544)
        self.assertEqual(res["returned"], 2)
        self.assertTrue(res["has_more"])
        self.assertIn("country", res["notes"])

    def test_page_past_end_still_reports_total(self):
        ch = FakeCH({"LIMIT 1 OFFSET 0": [explorer_row("a", 44)]})
        res = self.call({"limit": "50", "offset": "100"}, ch)
        self.assertEqual((res["total"], res["returned"], res["has_more"]), (44, 0, False))

    def test_invalid_input_is_400(self):
        with self.assertRaises(HTTPException) as cm:
            self.call({"attacker_ip": "x' OR 1=1"}, FakeCH())
        self.assertEqual(cm.exception.status_code, 400)

    def test_clickhouse_failure_is_an_error_not_an_empty_list(self):
        with self.assertRaises(HTTPException) as cm:
            self.call({}, FakeCH(fail=True))
        self.assertEqual(cm.exception.status_code, 502)

    def test_severity_filter_refused_when_postgres_down(self):
        with self.assertRaises(HTTPException) as cm:
            self.call({"severity": "critical"}, FakeCH(), pg=(None, None))
        self.assertEqual(cm.exception.status_code, 503)

    def test_degraded_listed_when_postgres_down_without_pg_filters(self):
        res = self.call({}, FakeCH({"LIMIT": [explorer_row("a", 1)]}), pg=(None, None))
        self.assertIn("severity_unavailable", res["degraded"])


class FakeResponse:
    def __init__(self, content=None, media_type=None, headers=None):
        self.content, self.media_type, self.headers = content, media_type, headers or {}


class TestExport(unittest.TestCase):
    def call(self, rows_by_marker):
        req = SimpleNamespace(query_params={"source": "external"})
        ch = FakeCH(rows_by_marker)
        with patch.object(api_main, "run_ch_query", side_effect=ch.query), \
             patch.object(api_main, "_pg_assessment_maps", return_value=({}, set())), \
             patch.object(api_main, "Response", FakeResponse):
            return run(api_main.export_sessions_csv(req)), ch

    def test_refuses_instead_of_truncating(self):
        with self.assertRaises(HTTPException) as cm:
            self.call({"LIMIT 1 OFFSET 0": [explorer_row("a", se.MAX_EXPORT_ROWS + 1)]})
        self.assertEqual(cm.exception.status_code, 413)

    def test_csv_contains_all_rows_and_neutralises_formulas(self):
        evil = explorer_row("=HYPERLINK(1)", 2)
        evil["session_id"] = "=cmd"
        rows = [explorer_row("a", 2), evil]
        res, ch = self.call({"LIMIT 1 OFFSET 0": [explorer_row("a", 2)], "session_id DESC\n": rows})
        lines = res.content.strip().splitlines()
        self.assertEqual(lines[0].split(",")[0], "session_id")
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[2].startswith("'=cmd"))
        self.assertEqual(res.headers["X-Total-Count"], "2")
        self.assertEqual(res.headers["X-Exported-Count"], "2")


class TestLegacySessionsAuthReconciliation(unittest.TestCase):
    def test_auth_success_survives_generator_results(self):
        """clickhouse_connect's named_results() is a generator; reading it twice lost auth successes."""
        session_row = dict(session_id="fc8fe4601601", start_time=datetime(2026, 12, 8, 17, 16, 42),
                           end_time=datetime(2026, 12, 8, 17, 16, 43), duration_seconds=1,
                           attacker_ip="138.226.239.233", country="GB", protocol="ssh", commands_executed=0,
                           files_transferred=0, credentials_tried=1, intent="", skill_level=0,
                           disconnection_reason="closed")

        def gen(rows):
            return SimpleNamespace(named_results=lambda: (r for r in rows))

        async def fake_query(sql):
            if "FROM clouddecept.auth_attempts" in sql and "GROUP BY session_id" in sql:
                return gen([{"session_id": "fc8fe4601601", "auth_count": 1, "max_success": 1}])
            if "FROM clouddecept.commands" in sql:
                return gen([])
            return gen([session_row])

        with patch.object(api_main, "run_ch_query", side_effect=fake_query):
            out = run(api_main.list_sessions(limit=10, offset=0, intent=None, min_skill_level=None, hours=None,
                                             attacker_ip=None, session_id="fc8fe4601601", has_commands=None,
                                             auth_success=None, response=None))
        self.assertEqual(len(out), 1)
        self.assertIs(out[0].auth_success, True)
        self.assertEqual(out[0].auth_outcome, "accepted")


class TestLegacySessionsPaging(unittest.TestCase):
    def test_limit_applies_to_distinct_sessions_and_total_header_set(self):
        captured = []

        async def fake_query(sql):
            captured.append(sql)
            return SimpleNamespace(named_results=lambda: [])

        async def fake_command(sql):
            captured.append(sql)
            return 25544

        resp = SimpleNamespace(headers={})
        with patch.object(api_main, "run_ch_query", side_effect=fake_query), \
             patch.object(api_main, "run_ch_command", side_effect=fake_command):
            run(api_main.list_sessions(limit=300, offset=0, intent=None, min_skill_level=None, hours=None,
                                       attacker_ip="47.84.5.135", session_id=None, has_commands=None,
                                       auth_success=None, response=resp))
        page_sql = captured[0]
        inner = page_sql.split("session_id IN (", 1)[1]
        self.assertIn("GROUP BY session_id", inner)
        self.assertIn("LIMIT 300 OFFSET 0", inner)
        self.assertEqual(resp.headers["X-Total-Count"], "25544")


if __name__ == "__main__":
    unittest.main()
