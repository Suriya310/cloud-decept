"""G7 regression tests: static checks on the dashboard source.

These pin presentation-layer fixes made during the G7 navigation and visual pass, where a
value or status was shown that no data source backed. They read the TSX source only
(stdlib, no Node), so they run in the backend test container.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "apps", "dashboard", "src")


def read(rel):
    with open(os.path.join(SRC, rel), encoding="utf-8") as fh:
        return fh.read()


class AnalyticsTruthfulness(unittest.TestCase):
    def setUp(self):
        self.src = read("app/analytics/page.tsx")

    def test_no_hardcoded_severity_breakdown(self):
        # Was "14 Critical / 0 High" regardless of the data (live: 87 / 1).
        self.assertNotRegex(self.src, r">\s*\d+ Critical / \d+ High\s*<")
        self.assertIn("statsThreatDist.critical", self.src)

    def test_no_invented_live_monitoring_status(self):
        self.assertNotIn("MONITORED", self.src)
        self.assertNotIn("Live Honeypot Ports", self.src)
        self.assertIn("activeSessionsSourceLabel(rawStats?.active_sessions_source)", self.src)

    def test_reconciliation_badges_use_backend_flags(self):
        for claim in ("100% RECONCILED", "EXACT ZERO-DRIFT MATCH", "RECONCILED & BALANCED"):
            self.assertNotIn(claim, self.src)
        self.assertIn("dataIntegrity.formula_balanced", self.src)
        self.assertIn("auth_formula_balanced", self.src)
        # Missing data must not render as a success state.
        self.assertIn("not checked", self.src)


class ActiveSessionsLabel(unittest.TestCase):
    def test_estimate_sources_are_labelled(self):
        utils = read("lib/utils.ts")
        self.assertIn("export function activeSessionsSourceLabel", utils)
        self.assertIn("'redis_live'", utils)
        self.assertIn("'clickhouse_unclosed_last_hour_estimate'", utils)
        overview = read("app/page.tsx")
        self.assertNotIn("OPEN NOW (COLLECTOR)", overview)


class SettingsAlerts(unittest.TestCase):
    def test_no_fictional_alert_rules(self):
        src = read("app/settings/page.tsx")
        for fake in ("PAGERDUTY", "DISCORD", "ENFORCED", "alert_exfil"):
            self.assertNotIn(fake, src)
        self.assertIn("No alert delivery is configured", src)


class MitreSelection(unittest.TestCase):
    def setUp(self):
        self.src = read("app/mitre/page.tsx")

    def test_no_fixed_default_technique(self):
        self.assertNotIn("|| 'T1082'", self.src)

    def test_no_heuristic_session_fallback(self):
        # Unmapped sessions were shown as evidence of a technique.
        self.assertNotIn("fallbackSessions", self.src)
        self.assertNotRegex(self.src, r"fetchSessions\(\{[^}]*limit:\s*300")
        self.assertIn("techniqueSessionsError", self.src)

    def test_scope_text_matches_unwindowed_endpoint(self):
        self.assertNotIn("Scope`", self.src)
        self.assertIn("Counts are all-time", self.src)


class GreenMeansVerified(unittest.TestCase):
    """Green is reserved for verified checks, never for attacker activity."""

    def test_accepted_auth_is_not_green(self):
        explorer = read("components/SessionExplorer.tsx")
        line = next(l for l in explorer.splitlines() if "accepted ({it.auth_success_events}" in l)
        self.assertNotIn("emerald", line)
        case = read("app/sessions/[sessionId]/page.tsx")
        line = next(l for l in case.splitlines() if "statusLabel === 'AUTH ACCEPTED'" in l)
        self.assertNotIn("emerald", line)

    def test_low_severity_is_not_green(self):
        explorer = read("components/SessionExplorer.tsx")
        line = next(l for l in explorer.splitlines() if l.strip().startswith("low:"))
        self.assertNotIn("emerald", line)

    def test_ai_run_status_green_only_when_validated(self):
        src = read("components/CaseProvenance.tsx")
        body = src[src.index("function statusClass"):]
        body = body[: body.index("\n}\n")]
        self.assertNotRegex(body, r"if \(s\) return '[^']*emerald")


class Navigation(unittest.TestCase):
    def test_mobile_drawer_and_rail(self):
        ctx = read("lib/SidebarContext.tsx")
        self.assertIn("mobileOpen", ctx)
        sidebar = read("components/Sidebar.tsx")
        self.assertIn("setMobileOpen(false)", sidebar)
        self.assertIn("-translate-x-full", sidebar)
        header = read("components/Header.tsx")
        self.assertIn("setMobileOpen(true)", header)
        shell = read("components/ContentShell.tsx")
        self.assertIn("lg:ml-16", shell)
        self.assertIn("lg:ml-64", shell)

    def test_every_nav_target_has_a_page(self):
        sidebar = read("components/Sidebar.tsx")
        hrefs = re.findall(r"href: '([^']+)'", sidebar)
        self.assertGreaterEqual(len(hrefs), 10)
        for href in hrefs:
            rel = "app/page.tsx" if href == "/" else f"app{href}/page.tsx"
            self.assertTrue(os.path.exists(os.path.join(SRC, rel)), href)

    def test_no_nested_main_elements(self):
        for rel in ("app/analytics/page.tsx", "app/settings/page.tsx"):
            self.assertNotIn("<main", read(rel), rel)

    def test_small_screen_session_cards(self):
        src = read("components/SessionExplorer.tsx")
        self.assertIn('md:hidden', src)
        self.assertIn('hidden md:block', src)


if __name__ == "__main__":
    unittest.main()
