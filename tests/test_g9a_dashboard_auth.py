"""G9a: dashboard authentication, authorization and the allow-listed proxy.

Account logic is tested against the in-memory store with a controllable clock.
The dashboard (TypeScript) side is checked statically: these tests fail on the
G8 code, which had no login, an open proxy and a client-side password toggle.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api import dashboard_auth as da  # noqa: E402

DASH = os.path.join(REPO, "apps", "dashboard")
SRC = os.path.join(DASH, "src")


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


def service(clock=None, limit=1000):
    clock = clock or Clock()
    svc = da.AuthService(
        da.MemoryStore(), clock=clock,
        limiter=da.GlobalRateLimiter(limit, 60, clock=lambda: clock.now.timestamp()),
        idle_seconds=1800, absolute_seconds=8 * 3600,
    )
    return svc, clock


PW = "correct horse battery staple"


class TestPasswordHashing(unittest.TestCase):
    def test_roundtrip_and_format(self):
        h = da.hash_password(PW)
        self.assertTrue(h.startswith("scrypt$16384$8$1$"))
        self.assertNotIn(PW, h)
        self.assertTrue(da.verify_password(PW, h))
        self.assertFalse(da.verify_password(PW + "x", h))

    def test_salted(self):
        self.assertNotEqual(da.hash_password(PW), da.hash_password(PW))

    def test_garbage_hash_never_verifies(self):
        for bad in ("", "plain", "md5$x$y", "scrypt$1$2$3$!!$!!"):
            self.assertFalse(da.verify_password(PW, bad))


class TestServiceToken(unittest.TestCase):
    def test_fails_closed_when_unconfigured_or_short(self):
        self.assertFalse(da.service_token_ok("anything", ""))
        self.assertFalse(da.service_token_ok("short", "short"))
        self.assertFalse(da.service_token_ok(None, "a" * 40))

    def test_exact_match_only(self):
        tok = "k" * 43
        self.assertTrue(da.service_token_ok(tok, tok))
        self.assertFalse(da.service_token_ok(tok[:-1] + "x", tok))


class TestLogin(unittest.TestCase):
    def setUp(self):
        self.svc, self.clock = service()
        self.svc.create_user("analyst", PW, "viewer")
        self.svc.create_user("chief", PW, "admin")

    def test_success_stores_only_token_hash(self):
        token, p = self.svc.login("analyst", PW)
        self.assertEqual((p.username, p.role), ("analyst", "viewer"))
        self.assertNotIn(token, self.svc.store.sessions)
        self.assertIn(da.token_hash(token), self.svc.store.sessions)
        self.assertGreaterEqual(len(token), 40)

    def test_unknown_user_and_bad_password_look_identical(self):
        with self.assertRaises(da.AuthError) as a:
            self.svc.login("nobody", PW)
        with self.assertRaises(da.AuthError) as b:
            self.svc.login("analyst", "wrong password!!")
        self.assertEqual((a.exception.status, a.exception.message), (b.exception.status, b.exception.message))
        self.assertEqual(a.exception.status, 401)

    def test_lockout_after_five_failures(self):
        for _ in range(da.LOCKOUT_THRESHOLD):
            with self.assertRaises(da.AuthError):
                self.svc.login("analyst", "wrong password!!")
        with self.assertRaises(da.AuthError) as e:
            self.svc.login("analyst", PW)  # correct password is refused while locked
        self.assertEqual(e.exception.status, 423)
        self.clock.advance(da.LOCKOUT_SECONDS + 1)
        token, _ = self.svc.login("analyst", PW)
        self.assertTrue(token)

    def test_success_resets_failure_count(self):
        for _ in range(da.LOCKOUT_THRESHOLD - 1):
            with self.assertRaises(da.AuthError):
                self.svc.login("analyst", "wrong password!!")
        self.svc.login("analyst", PW)
        self.assertEqual(self.svc.store.get_user_by_name("analyst").failed_attempts, 0)

    def test_global_rate_limit(self):
        svc, _ = service(limit=3)
        svc.create_user("analyst", PW, "viewer")
        for _ in range(3):
            with self.assertRaises(da.AuthError):
                svc.login("analyst", "wrong password!!")
        with self.assertRaises(da.AuthError) as e:
            svc.login("analyst", PW)
        self.assertEqual(e.exception.status, 429)

    def test_disabled_account_cannot_sign_in(self):
        self.svc.set_disabled("analyst", True)
        with self.assertRaises(da.AuthError) as e:
            self.svc.login("analyst", PW)
        self.assertEqual(e.exception.status, 401)

    def test_every_attempt_is_audited_without_password(self):
        with self.assertRaises(da.AuthError):
            self.svc.login("analyst", "wrong password!!")
        self.svc.login("analyst", PW)
        outcomes = [(a["action"], a["outcome"]) for a in self.svc.store.audit if a["action"] == "login"]
        self.assertEqual(outcomes, [("login", "failure"), ("login", "success")])
        self.assertNotIn("wrong password", repr(self.svc.store.audit))


class TestSessions(unittest.TestCase):
    def setUp(self):
        self.svc, self.clock = service()
        self.svc.create_user("analyst", PW, "viewer")
        self.token, _ = self.svc.login("analyst", PW)

    def test_validate_returns_role_from_database(self):
        self.assertEqual(self.svc.validate(self.token).role, "viewer")

    def test_unknown_and_missing_tokens(self):
        for t in (None, "", "x" * 300, "not-a-real-token"):
            with self.assertRaises(da.AuthError) as e:
                self.svc.validate(t)
            self.assertEqual(e.exception.status, 401)

    def test_idle_expiry(self):
        self.clock.advance(1799)
        self.svc.validate(self.token)  # activity refreshes the idle window
        self.clock.advance(1799)
        self.svc.validate(self.token)
        self.clock.advance(1801)
        with self.assertRaises(da.AuthError) as e:
            self.svc.validate(self.token)
        self.assertIn("inactivity", e.exception.message)

    def test_absolute_expiry_despite_activity(self):
        for _ in range(17):  # 17 x 29 min = 8 h 13 min
            self.clock.advance(29 * 60)
            try:
                self.svc.validate(self.token)
            except da.AuthError as e:
                self.assertIn("expired", e.message)
                return
        self.fail("session outlived the absolute limit")

    def test_logout_revokes(self):
        self.svc.logout(self.token)
        with self.assertRaises(da.AuthError):
            self.svc.validate(self.token)

    def test_password_change_signs_out_everywhere(self):
        self.svc.set_password("analyst", "another long passphrase")
        with self.assertRaises(da.AuthError):
            self.svc.validate(self.token)

    def test_disable_signs_out(self):
        self.svc.set_disabled("analyst", True)
        with self.assertRaises(da.AuthError):
            self.svc.validate(self.token)


class TestCredentialReveal(unittest.TestCase):
    def setUp(self):
        self.svc, _ = service()
        self.svc.create_user("analyst", PW, "viewer")
        self.svc.create_user("chief", PW, "admin")

    def test_viewer_denied_and_audited(self):
        token, _ = self.svc.login("analyst", PW)
        with self.assertRaises(da.AuthError) as e:
            self.svc.authorize_credential_reveal(token, "abc123def456")
        self.assertEqual(e.exception.status, 403)
        last = self.svc.store.audit[-1]
        self.assertEqual((last["action"], last["outcome"], last["target"]), ("credential_reveal", "denied", "abc123def456"))

    def test_admin_granted_and_audited(self):
        token, _ = self.svc.login("chief", PW)
        self.svc.authorize_credential_reveal(token, "abc123def456")
        last = self.svc.store.audit[-1]
        self.assertEqual((last["username"], last["outcome"]), ("chief", "granted"))

    def test_expired_admin_session_denied(self):
        token, _ = self.svc.login("chief", PW)
        self.svc.logout(token)
        with self.assertRaises(da.AuthError) as e:
            self.svc.authorize_credential_reveal(token, "abc123def456")
        self.assertEqual(e.exception.status, 401)


class TestAccountManagement(unittest.TestCase):
    def test_validation(self):
        svc, _ = service()
        with self.assertRaises(ValueError):
            svc.create_user("ab", PW, "viewer")
        with self.assertRaises(ValueError):
            svc.create_user("analyst", "short", "viewer")
        with self.assertRaises(ValueError):
            svc.create_user("analyst", PW, "root")

    def test_no_http_endpoint_creates_users(self):
        main = read(REPO, "backend", "api", "main.py")
        routes = re.findall(r'@app\.(?:post|put|patch|delete)\("(/dashboard-auth/[^"]+)"', main)
        self.assertEqual(sorted(routes), sorted([
            "/dashboard-auth/login", "/dashboard-auth/validate", "/dashboard-auth/logout",
            "/dashboard-auth/credential-reveal",
        ]))
        for r in ("/dashboard-auth/login", "/dashboard-auth/validate", "/dashboard-auth/logout",
                  "/dashboard-auth/credential-reveal"):
            self.assertRegex(main, re.escape(f'@app.post("{r}", dependencies=[Depends(require_dashboard_service)])'))


class TestDashboardStatic(unittest.TestCase):
    def test_open_rewrites_removed(self):
        cfg = read(DASH, "next.config.js")
        self.assertNotRegex(cfg, r"async\s+rewrites\s*\(")
        self.assertNotIn("destination:", cfg)
        self.assertIn("X-Frame-Options", cfg)

    def test_proxy_allowlist_excludes_writes(self):
        src = read(SRC, "lib", "server", "proxyAllowlist.ts")
        allow = src[src.index("export const ALLOWLIST"):src.index("];", src.index("export const ALLOWLIST"))]
        allow = re.sub(r"//[^\n]*", "", allow)
        # G9: the read-only GET /deception/actions is allowed; decide/apply never are.
        self.assertEqual(re.findall(r"r\('backend', '(\w+)', '/deception[^']*'", allow), ["GET"])
        for forbidden in ("ingest", "update-session", "deception/decide", "deception/apply", "analysis/execute", "orchestrate",
                          "'DELETE'", "'PUT'", "/summarize", "/classify", "/adapt", "/extract-iocs", "/map-mitre"):
            self.assertNotIn(forbidden, allow, forbidden)
        services = set(re.findall(r"r\('(\w+)',", allow))
        self.assertEqual(services, {"backend", "collector", "adaptive", "intent"})
        self.assertNotIn("threat-intel'", src[src.index("export type Service"):src.index(";", src.index("export type Service"))])
        posts = re.findall(r"r\('(\w+)', 'POST', `?'?([^`',]+)", allow)
        self.assertEqual(sorted(p[1] for p in posts), sorted(["/search/sessions", "/sessions/${SID}/ai-analysis"]))

    def test_proxy_validates_session_and_masks_passwords(self):
        route = read(SRC, "app", "api", "[service]", "[...path]", "route.ts")
        self.assertIn("validateToken(", route)
        self.assertIn("matchRule(", route)
        self.assertIn("maskCredentials(", route)
        self.assertIn("sameOrigin(", route)
        # The validation happens before the upstream request is made
        self.assertLess(route.index("validateToken("), route.index("await forward("))

    def test_cookie_flags(self):
        auth = read(SRC, "lib", "server", "auth.ts")
        self.assertRegex(auth, r"httpOnly: true")
        self.assertRegex(auth, r"secure: true")
        self.assertRegex(auth, r"sameSite: 'strict'")

    def test_middleware_protects_every_page_but_login(self):
        mw = read(SRC, "middleware.ts")
        self.assertIn("/dashboard-auth/validate", mw)
        m = re.search(r"matcher: \['([^']+)'\]", mw)
        self.assertEqual(m.group(1), "/((?!api/|login|_next/static|_next/image|favicon\\\\.ico).*)")

    def test_service_token_never_reaches_client_code(self):
        for root, _, files in os.walk(SRC):
            for name in files:
                if not name.endswith((".ts", ".tsx")):
                    continue
                path = os.path.join(root, name)
                text = read(path)
                rel = os.path.relpath(path, SRC).replace(os.sep, "/")
                if "'use client'" in text:
                    self.assertNotIn("lib/server", text, rel)
                    self.assertNotIn("DASHBOARD_SERVICE_TOKEN", text, rel)
                self.assertNotIn("NEXT_PUBLIC_DASHBOARD", text, rel)

    def test_reveal_is_server_authorized(self):
        page = read(SRC, "app", "sessions", "[sessionId]", "page.tsx")
        self.assertNotIn("setShowRawPasswords", page)
        self.assertIn("api.revealSessionCredentials(", page)
        self.assertIn("isAdmin ?", page)
        route = read(SRC, "app", "api", "credentials", "reveal", "route.ts")
        self.assertIn("'credential-reveal'", route)
        self.assertNotIn("role", route.split("callAuthApi")[1].split(")")[0])

    def test_login_next_param_is_relative_only(self):
        page = read(SRC, "app", "login", "page.tsx")
        self.assertIn("raw.startsWith('//')", page)

    def test_compose_passes_token_to_both_services(self):
        for f in ("docker-compose.yml", "docker-compose.oracle.yml"):
            self.assertEqual(read(REPO, f).count("DASHBOARD_SERVICE_TOKEN=${DASHBOARD_SERVICE_TOKEN:-}"), 2, f)


if __name__ == "__main__":
    unittest.main()


class TestG9BrowserSuiteFindings(unittest.TestCase):
    """Defects found by the G9 browser suite (each fails on the G8 code)."""

    def test_auth_page_has_no_client_side_password_toggle(self):
        page = read(SRC, "app", "auth", "page.tsx")
        self.assertNotIn("showRawPasswords", page)
        self.assertNotIn("Show Passwords", page)
        self.assertIn('data-testid="passwords-masked-note"', page)

    def test_explorer_export_reports_failure_in_page(self):
        ex = read(SRC, "components", "SessionExplorer.tsx")
        self.assertIn('data-testid="export-error"', ex)
        self.assertIn("Nothing was downloaded.", ex)
        self.assertIn("e.preventDefault()", ex)

    def test_missing_duration_is_not_nan(self):
        utils = read(SRC, "lib", "utils.ts")
        body = utils[utils.index("export function formatDuration"):]
        self.assertIn("Number.isFinite(seconds)", body.split("}")[0] + body.split("}")[1])

    def test_proxy_leaves_identifier_validation_to_the_api(self):
        # A malformed IP must reach the API so the UI can say "not a valid IP" (not "no sessions").
        allow = read(SRC, "lib", "server", "proxyAllowlist.ts")
        self.assertIn("const SEG = '[^/]{1,128}';", allow)
        self.assertIn("const IP = SEG;", allow)

    def test_deception_preview_scope_is_not_overstated(self):
        page = read(SRC, "app", "adaptations", "page.tsx")
        self.assertNotRegex(page, r"of \{totalSessionsCount\} Decisions")
        self.assertIn("most recent sessions loaded (a sample of", page)


class TestG8SmallIssues(unittest.TestCase):
    """Two of the G8 report's remaining limitations, fixed in G9."""

    def test_unknown_explorer_parameter_is_refused(self):
        from backend.api import session_explorer as se
        with self.assertRaises(se.ExplorerValidationError):
            se.parse_filters({"intent": "credential_access"})
        se.parse_filters({"source": "external", "sort": "triage", "limit": "8", "offset": "0", "has_commands": "true"})

    def test_high_value_rules_use_known_parameters(self):
        from backend.api import session_explorer as se
        main = read(REPO, "backend", "api", "main.py")
        block = main[main.index("HIGH_VALUE_RULES = "):main.index("]", main.index("HIGH_VALUE_RULES = ")) + 1]
        inner = "".join(re.findall(r'"filters": \{([^}]*)\}', main))
        self.assertIn("has_commands", inner)
        for key in re.findall(r'"(\w+)":', inner):
            self.assertIn(key, se.KNOWN_PARAMS)

    def test_analysis_runs_404_for_unknown_session(self):
        main = read(REPO, "backend", "api", "main.py")
        fn = main[main.index("async def get_session_analysis_runs"):main.index("runs = []", main.index("async def get_session_analysis_runs"))]
        self.assertIn('status_code=404, detail="Session not found"', fn)


class TestG9MitreTechniqueSessions(unittest.TestCase):
    def test_ordered_and_failure_is_an_error(self):
        main = read(REPO, "backend", "api", "main.py")
        fn = main[main.index("async def get_technique_sessions"):main.index('@app.get("/attackers/top")')]
        self.assertIn("ORDER BY last_match DESC, session_id DESC", fn)
        self.assertIn('status_code=502, detail="Technique session query failed"', fn)
        self.assertNotIn("SELECT DISTINCT session_id", fn)
        page = read(SRC, "app", "mitre", "page.tsx")
        self.assertNotIn("not ranked", page)


class TestG9ExplorerEmptyResult(unittest.TestCase):
    """An empty first page is an exact total of 0 without a second full query."""

    def _run(self, params):
        import asyncio
        from unittest.mock import MagicMock, patch
        from backend.api import main as api_main
        calls = []

        async def empty(sql, *a, **k):
            calls.append(sql)
            r = MagicMock()
            r.named_results.return_value = iter([])
            return r

        with patch.object(api_main, "run_ch_query", side_effect=empty), \
             patch.object(api_main, "_pg_assessment_maps", return_value=({}, set())):
            out = asyncio.run(api_main._explorer_query(params, paginate=True))
        return out, calls

    def test_first_page_empty_needs_one_query(self):
        (_f, items, total, _d), calls = self._run({"attacker_ip": "203.0.113.77", "limit": "50", "offset": "0"})
        self.assertEqual((items, total, len(calls)), ([], 0, 1))

    def test_page_past_the_end_still_probes_for_the_total(self):
        (_f, items, total, _d), calls = self._run({"limit": "50", "offset": "500"})
        self.assertEqual(len(calls), 2)


class TestG9CommandsExportScope(unittest.TestCase):
    """The Commands page loads at most 300 events; it must say so and the export must not imply 'all'."""

    def test_limit_is_disclosed(self):
        page = read(SRC, "app", "commands", "page.tsx")
        self.assertIn("const COMMANDS_LIMIT = 300;", page)
        self.assertIn("limit: COMMANDS_LIMIT,", page)
        self.assertIn('data-testid="commands-limit-note"', page)
        self.assertIn("Export loaded rows ({filteredCommands.length})", page)
        self.assertNotIn("<span>Export CSV</span>", page)
