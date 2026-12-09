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
        for forbidden in ("ingest", "update-session", "deception", "analysis/execute", "orchestrate",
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
