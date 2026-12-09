"""
G9 follow-up: deception decisions/outcomes are recorded truthfully, the cloud-API mock
no longer logs adaptations it did not deliver, and the Overview newest-sessions panel
is served from a short, labelled cache.
"""

import asyncio
import json
import os
import re
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api import deception_action_store as dstore  # noqa: E402
from backend.api import main as api_main  # noqa: E402


def read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return fh.read()


def result(rows):
    r = MagicMock()
    r.named_results.return_value = iter(list(rows))
    return r


DECISION = {
    "deception_policy_version": "dde-v1",
    "session_id": "abcdef123456",
    "forensic_evidence_hash": "a" * 64,
    "analysis_context_hash": "b" * 64,
    "decision_status": "ACTION_SELECTED",
    "selected_capability": "DECOY_CLOUD_RESOURCE",
    "reason_codes": ["CLOUD_DISCOVERY"],
    "execution_mode": "AVAILABLE_ON_DEMAND",
    "action_parameters": {"resource_type": "ec2", "secret_access_key": "SHOULD-NOT-BE-STORED", "nested": {"password": "x"}},
    "action_fingerprint": "f" * 64,
}


class TestDeceptionActionStore(unittest.TestCase):
    def test_decide_row_is_never_an_application(self):
        row = dstore.build_deception_action_row("decide", DECISION)
        self.assertEqual(row["application_status"], "NOT_APPLIED")
        self.assertEqual(row["environment_changed"], 0)
        self.assertEqual(set(row), set(dstore.COLUMNS))

    def test_secret_like_parameters_are_masked(self):
        row = dstore.build_deception_action_row("decide", DECISION)
        self.assertNotIn("SHOULD-NOT-BE-STORED", row["action_parameters"])
        params = json.loads(row["action_parameters"])
        self.assertEqual(params["secret_access_key"], "[masked]")
        self.assertEqual(params["nested"]["password"], "[masked]")
        self.assertEqual(params["resource_type"], "ec2")

    def test_key_material_is_masked_but_identifiers_are_kept(self):
        masked = ["api_key", "API-Key", "key", "signing_key", "apikey", "x_api_key", "private_key",
                  "session_token", "db_password", "pwd", "client_secret", "aws_credentials"]
        kept = ["access_key_id", "key_id", "keyword", "monkey", "keys_seen", "decoy_type",
                "target_path", "resource_type", "username_hint", "synthetic_marker", "synthetic_credential_type"]
        params = {n: "VALUE-" + n for n in masked + kept}
        out = json.loads(dstore.build_deception_action_row("decide", {**DECISION, "action_parameters": params})["action_parameters"])
        for n in masked:
            self.assertEqual(out[n], "[masked]", n)
        for n in kept:
            self.assertEqual(out[n], "VALUE-" + n, n)

    def test_engine_parameters_keep_their_decoy_id(self):
        # The synthetic decoy ID the engine emits is an identifier, not a secret.
        row = dstore.build_deception_action_row("decide", {**DECISION, "action_parameters": {
            "access_key_id": "AKIA0000000000000000", "synthetic_marker": "NON_PRODUCTION_HONEY_TOKEN"}})
        self.assertIn("AKIA0000000000000000", row["action_parameters"])

    def test_environment_changed_only_when_explicitly_true(self):
        for value, expected in ((True, 1), (False, 0), (None, 0), ("true", 0), (1, 0)):
            row = dstore.build_deception_action_row(
                "apply", DECISION, {"status": "X", "environment_changed": value, "details": {}})
            self.assertEqual(row["environment_changed"], expected, value)

    def test_persist_never_raises(self):
        client = MagicMock()
        client.insert.side_effect = RuntimeError("down")
        self.assertFalse(dstore.persist_deception_action(client, dstore.build_deception_action_row("decide", DECISION)))
        self.assertFalse(dstore.persist_deception_action(None, dstore.build_deception_action_row("decide", DECISION)))

    def test_table_is_created_with_the_schema(self):
        self.assertIn("CREATE TABLE IF NOT EXISTS deception_actions", dstore.DECEPTION_ACTIONS_DDL)
        self.assertIn("dstore.DECEPTION_ACTIONS_DDL", read("backend", "api", "main.py"))


class TestDeceptionEndpoints(unittest.TestCase):
    def test_actions_endpoint_dedupes_and_reports_exact_total(self):
        captured = []

        async def fake(sql, *a, **k):
            captured.append(sql)
            return result([{**dstore.build_deception_action_row("decide", DECISION), "total_rows": 1}])

        with patch.object(api_main, "run_ch_query", side_effect=fake):
            out = asyncio.run(api_main.list_deception_actions(session_id=None, limit=50))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["environment_changed_count"], 0)
        self.assertIn("LIMIT 1 BY event_id", captured[0])
        self.assertIn("uniqExact(event_id)", captured[0])
        self.assertNotIn("FINAL", captured[0])

    def test_actions_endpoint_failure_is_502(self):
        async def boom(sql, *a, **k):
            raise RuntimeError("ClickHouse down")

        with patch.object(api_main, "run_ch_query", side_effect=boom):
            with self.assertRaises(api_main.HTTPException) as cm:
                asyncio.run(api_main.list_deception_actions(session_id=None, limit=50))
        self.assertEqual(cm.exception.status_code, 502)

    def test_actions_endpoint_rejects_bad_session_id(self):
        with self.assertRaises(api_main.HTTPException) as cm:
            asyncio.run(api_main.list_deception_actions(session_id="x'; DROP", limit=5))
        self.assertEqual(cm.exception.status_code, 400)

    def test_decide_and_apply_are_recorded(self):
        main = read("backend", "api", "main.py")
        self.assertIn('await _record_deception_action("decide", decision.to_dict())', main)
        self.assertIn('await _record_deception_action("apply", result.decision, result.application)', main)

    def test_dashboard_reads_actions_but_cannot_call_decide_or_apply(self):
        allow = read("apps", "dashboard", "src", "lib", "server", "proxyAllowlist.ts")
        self.assertIn("r('backend', 'GET', '/deception/actions')", allow)
        self.assertNotRegex(allow, r"deception/(decide|apply)")


class TestCloudMockLogging(unittest.TestCase):
    def setUp(self):
        self.src = read("services", "cloud-api-mock", "src", "main.py")

    def test_describe_instances_logs_what_was_sent(self):
        block = self.src[self.src.index("async def process_background_tasks"):self.src.index("asyncio.create_task(process_background_tasks())")]
        self.assertIn('{}, response, intent_result.get("intent"), False', block)
        self.assertIn("adaptation_computed_not_delivered=(adapted != response)", block)

    def test_no_log_event_hard_codes_true(self):
        calls = re.findall(r"log_event\((.*?)\)\n", self.src, flags=re.S)
        self.assertTrue(calls)
        for c in calls:
            self.assertFalse(c.rstrip().endswith("True"), c)


class TestOverviewRecentCache(unittest.TestCase):
    def setUp(self):
        api_main._OVERVIEW_RECENT_CACHE.clear()
        api_main._OVERVIEW_RECENT_LOCKS.clear()

    def _patched(self, calls, degraded=()):
        async def fake(params, paginate=True, max_limit=500):
            calls.append(dict(params))
            f = api_main.sessexp.parse_filters(params)
            return f, [{"session_id": "abcdef123456"}], 42, list(degraded)
        return patch.object(api_main, "_explorer_query", side_effect=fake)

    def test_same_query_as_the_explorer_and_cached(self):
        calls = []
        with self._patched(calls):
            a = asyncio.run(api_main.overview_recent_sessions(hours=24))
            b = asyncio.run(api_main.overview_recent_sessions(hours=24))
        self.assertEqual(len(calls), 1)
        p = calls[0]
        self.assertEqual((p["source"], p["sort"], p["order"], p["limit"], p["offset"]), ("external", "start_time", "desc", "8", "0"))
        self.assertIn("start_from", p)
        self.assertEqual((a["total"], a["cache_age_seconds"]), (42, 0))
        self.assertEqual(b["total"], 42)
        self.assertIn("cache_age_seconds", b)

    def test_all_time_has_no_start_from_and_windows_are_separate(self):
        calls = []
        with self._patched(calls):
            asyncio.run(api_main.overview_recent_sessions(hours=87600))
            asyncio.run(api_main.overview_recent_sessions(hours=24))
        self.assertEqual(len(calls), 2)
        self.assertNotIn("start_from", calls[0])

    def test_degraded_answers_are_not_cached(self):
        calls = []
        with self._patched(calls, degraded=("severity_unavailable",)):
            asyncio.run(api_main.overview_recent_sessions(hours=24))
            asyncio.run(api_main.overview_recent_sessions(hours=24))
        self.assertEqual(len(calls), 2)

    def test_cache_expires(self):
        calls = []
        with self._patched(calls):
            asyncio.run(api_main.overview_recent_sessions(hours=24))
            t, body = api_main._OVERVIEW_RECENT_CACHE[24]
            api_main._OVERVIEW_RECENT_CACHE[24] = (t - api_main.OVERVIEW_RECENT_CACHE_TTL - 1, body)
            asyncio.run(api_main.overview_recent_sessions(hours=24))
        self.assertEqual(len(calls), 2)

    def test_overview_shows_cache_age(self):
        page = read("apps", "dashboard", "src", "app", "page.tsx")
        self.assertIn("api.overviewRecent(timeWindowHours, ctrl.signal)", page)
        self.assertIn('data-testid="recent-cache-age"', page)
        self.assertIn("r('backend', 'GET', '/explorer/overview-recent')",
                      read("apps", "dashboard", "src", "lib", "server", "proxyAllowlist.ts"))


if __name__ == "__main__":
    unittest.main()
