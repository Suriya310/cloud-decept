"""G8 regression tests: defects found while running user journeys A-F and edge cases.

Static checks on the dashboard source (stdlib only), like test_g7_dashboard_truthfulness.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "apps", "dashboard", "src")


def read(rel):
    with open(os.path.join(SRC, rel), encoding="utf-8") as fh:
        return fh.read()


class NoInventedStatus(unittest.TestCase):
    def test_analytics_clickhouse_status_comes_from_health(self):
        src = read("app/analytics/page.tsx")
        self.assertNotIn("ClickHouse Engine Online", src)
        self.assertIn("connectionStatus.clickhouse", src)

    def test_mitre_has_no_hardcoded_live_buffer(self):
        src = read("app/mitre/page.tsx")
        self.assertNotIn("0 currently active in memory buffer", src)
        self.assertNotIn("REAL-TIME STREAM IDLE", src)

    def test_no_ping_animations(self):
        for rel in ("app/analytics/page.tsx", "app/settings/page.tsx", "components/GeographicMap.tsx"):
            self.assertNotIn("animate-ping", read(rel), rel)


class ErrorsAreNotEmptyState(unittest.TestCase):
    def test_adaptive_lookup_only_maps_404_to_none(self):
        api = read("lib/api.ts")
        body = api[api.index("getAdaptiveSession"):]
        body = body[: body.index("// Intent Engine")]
        self.assertNotIn(".catch(() => null)", body)
        self.assertIn("404", body)
        page = read("app/sessions/[sessionId]/page.tsx")
        self.assertIn("adaptiveError", page)
        self.assertIn("could not be reached", page)


class CaseIdValidation(unittest.TestCase):
    def test_malformed_id_is_not_reported_as_missing(self):
        page = read("app/sessions/[sessionId]/page.tsx")
        self.assertIn("INVALID SESSION ID", page)
        self.assertIn("decodeURIComponent(sessionId)", page)
        # The client-side pattern matches the API's session-ID pattern.
        cls = open(os.path.join(ROOT, "backend", "api", "source_classification.py"), encoding="utf-8").read()
        backend = re.search(r'_SESSION_ID_RE = re\.compile\(r"(.+?)"\)', cls).group(1)
        self.assertIn(f"/{backend}/", page)


class Consistency(unittest.TestCase):
    def test_skill_badges_show_the_stored_number(self):
        src = read("app/page.tsx")
        self.assertNotIn("SKILL {threat.label.toUpperCase()}", src)
        self.assertNotIn("SKILL: {threat.label.toUpperCase()}", src)
        self.assertIn("s.skill_level}/10", src)

    def test_breadcrumb_matches_navigation_label(self):
        self.assertIn(">Source IPs</Link>", read("app/attackers/[ip]/page.tsx"))

    def test_overview_does_not_duplicate_health_poll(self):
        src = read("app/page.tsx")
        mount = src[src.index("// Fetch authoritative REST telemetry on mount"):]
        mount = mount[: mount.index("}, [")]
        self.assertNotIn("fetchConnectionStatus()", mount)


if __name__ == "__main__":
    unittest.main()
