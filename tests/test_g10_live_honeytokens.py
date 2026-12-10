"""
G10: live credential honeytokens served by the SSH honeypot.

Covers the pure honeytoken logic (shared with Cowrie), the API's internal delivery endpoint,
storage, reuse detection, the case file, the Cowrie module's safety properties (static), and
the compose wiring (off by default).
"""

import asyncio
import importlib.util
import json
import os
import re
import sys
import unittest
from unittest.mock import MagicMock, patch

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api import deception_action_store as dstore  # noqa: E402
from backend.api import main as api_main  # noqa: E402

COWRIE_CMDS = os.path.join(REPO, "configs", "cowrie", "cowrie", "commands")
_spec = importlib.util.spec_from_file_location("honeytoken_core", os.path.join(COWRIE_CMDS, "honeytoken_core.py"))
core = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(core)

SECRET = b"s" * 48
TOKEN = "t" * 40


def read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return fh.read()


def result(rows):
    r = MagicMock()
    r.named_results.return_value = iter(list(rows))
    return r


class FakeRequest:
    def __init__(self, body, token=TOKEN):
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = {api_main.DECEPTION_LIVE_TOKEN_HEADER: token} if token is not None else {}

    async def body(self):
        return self._body


def payload(session="abcdef123456", path="/root/.aws/credentials"):
    kid, sec = core.derive(SECRET, session)
    return core.delivery_payload(session, path, kid, sec, 1_765_000_000.0), sec


class TestHoneytokenCore(unittest.TestCase):
    def test_keys_are_deterministic_and_per_session(self):
        a1, s1 = core.derive(SECRET, "abcdef123456")
        a2, s2 = core.derive(SECRET, "abcdef123456")
        b, _ = core.derive(SECRET, "0123456789ab")
        c, _ = core.derive(b"x" * 48, "abcdef123456")
        self.assertEqual((a1, s1), (a2, s2))
        self.assertNotEqual(a1, b)
        self.assertNotEqual(a1, c)

    def test_key_format_looks_like_aws_and_is_recognisable(self):
        kid, sec = core.derive(SECRET, "abcdef123456")
        self.assertRegex(kid, r"^AKIA[A-Z2-7]{16}$")
        self.assertEqual(len(sec), 40)
        self.assertRegex(sec, r"^[A-Za-z0-9+/]{40}$")

    def test_rendered_file_has_a_constant_size(self):
        for sid in ("abcdef123456", "0123456789ab", "unattributed"):
            kid, sec = core.derive(SECRET, sid)
            self.assertEqual(len(core.render(kid, sec)), core.CREDENTIALS_SIZE)

    def test_short_secret_is_refused(self):
        with self.assertRaises(ValueError):
            core.derive(b"short", "abcdef123456")

    def test_off_unless_switched_on_with_a_secret(self):
        self.assertFalse(core.enabled({}))
        self.assertFalse(core.enabled({"CD_HONEYTOKENS": "on"}))
        self.assertFalse(core.enabled({"CD_HONEYTOKENS": "on", "CD_HONEYTOKEN_SECRET": "x" * 31}))
        self.assertFalse(core.enabled({"CD_HONEYTOKENS": "off", "CD_HONEYTOKEN_SECRET": "x" * 48}))
        self.assertTrue(core.enabled({"CD_HONEYTOKENS": "on", "CD_HONEYTOKEN_SECRET": "x" * 48}))

    def test_payload_never_contains_the_secret_part(self):
        p, sec = payload()
        self.assertNotIn(sec, json.dumps(p))
        self.assertEqual(p["fingerprint"], core.fingerprint(sec))
        self.assertRegex(p["fingerprint"], r"^[0-9a-f]{12}$")
        self.assertEqual(p["synthetic_marker"], "NON_PRODUCTION_HONEY_TOKEN")

    def test_delivery_id_is_stable_per_session_and_path(self):
        self.assertEqual(core.delivery_event_id("abcdef123456", "/a"), core.delivery_event_id("abcdef123456", "/a"))
        self.assertNotEqual(core.delivery_event_id("abcdef123456", "/a"), core.delivery_event_id("abcdef123456", "/b"))

    def test_session_label(self):
        self.assertEqual(core.session_label("abcdef123456"), "abcdef123456")
        self.assertEqual(core.session_label(None), "unattributed")
        self.assertEqual(core.session_label("x'; DROP"), "unattributed")


class TestLiveDeliveryStorage(unittest.TestCase):
    def test_valid_payload_passes_and_bad_fields_fail(self):
        p, _ = payload()
        self.assertIsNone(dstore.validate_live_delivery(p))
        for field, bad in (("access_key_id", "AKIA123"), ("session_id", "x'; DROP"), ("fingerprint", "zz"),
                           ("synthetic_marker", "REAL"), ("path", "../etc"), ("event_id", "not-a-uuid"),
                           ("delivered_at", "soon")):
            self.assertIsNotNone(dstore.validate_live_delivery({**p, field: bad}), field)

    def test_row_is_a_real_change_and_holds_no_secret(self):
        p, sec = payload()
        row = dstore.build_live_delivery_row(p)
        self.assertEqual(set(row), set(dstore.COLUMNS))
        self.assertEqual(row["endpoint"], "live:cowrie")
        self.assertEqual(row["environment_changed"], 1)
        self.assertEqual(row["application_status"], "DELIVERED")
        self.assertEqual(row["event_id"], p["event_id"])
        params = json.loads(row["action_parameters"])
        self.assertEqual(params["access_key_id"], p["access_key_id"])
        self.assertNotIn(sec, json.dumps(row, default=str))

    def test_insert_raises_without_client(self):
        p, _ = payload()
        with self.assertRaises(RuntimeError):
            dstore.insert_deception_action(None, dstore.build_live_delivery_row(p))


class TestLiveDeliveryEndpoint(unittest.TestCase):
    def call(self, req, configured=TOKEN, client=None):
        client = client if client is not None else MagicMock()
        with patch.dict(os.environ, {"DECEPTION_LIVE_TOKEN": configured}), \
                patch.object(api_main, "clickhouse_client", client):
            return asyncio.run(api_main.record_live_delivery(req)), client

    def status_of(self, req, **kw):
        with self.assertRaises(api_main.HTTPException) as cm:
            self.call(req, **kw)
        return cm.exception.status_code

    def test_stores_a_valid_delivery(self):
        p, _ = payload()
        out, client = self.call(FakeRequest(p))
        self.assertEqual(out, {"recorded": True, "event_id": p["event_id"]})
        args, kwargs = client.insert.call_args
        self.assertEqual(args[0], "deception_actions")
        self.assertEqual(kwargs["column_names"], dstore.COLUMNS)

    def test_wrong_missing_or_unconfigured_token_looks_like_404(self):
        p, _ = payload()
        self.assertEqual(self.status_of(FakeRequest(p, token="wrong")), 404)
        self.assertEqual(self.status_of(FakeRequest(p, token=None)), 404)
        self.assertEqual(self.status_of(FakeRequest(p), configured=""), 404)
        self.assertEqual(self.status_of(FakeRequest(p, token="short"), configured="short"), 404)

    def test_bad_payloads_are_refused(self):
        p, _ = payload()
        self.assertEqual(self.status_of(FakeRequest(b"{not json")), 400)
        self.assertEqual(self.status_of(FakeRequest([1, 2])), 400)
        self.assertEqual(self.status_of(FakeRequest({**p, "access_key_id": "nope"})), 422)
        self.assertEqual(self.status_of(FakeRequest(b"x" * 5000)), 413)

    def test_storage_failure_is_503_so_the_honeypot_retries(self):
        p, _ = payload()
        client = MagicMock()
        client.insert.side_effect = RuntimeError("ClickHouse down")
        self.assertEqual(self.status_of(FakeRequest(p), client=client), 503)

    def test_route_is_internal_only(self):
        allow = read("apps", "dashboard", "src", "lib", "server", "proxyAllowlist.ts")
        self.assertNotIn("/internal", allow)


class TestReuseAndCaseFile(unittest.TestCase):
    def test_reuse_is_attached_to_live_rows(self):
        p, _ = payload()
        live = {**dstore.build_live_delivery_row(p), "total_rows": 1}
        calls = []

        async def fake(sql, *a, **k):
            calls.append(sql)
            if "ARRAY JOIN" in sql:
                return result([
                    {"key": p["access_key_id"], "session_id": "abcdef123456", "first_seen": "2026-12-10 01:00:00", "commands": 1},
                    {"key": p["access_key_id"], "session_id": "0123456789ab", "first_seen": "2026-12-11 01:00:00", "commands": 2},
                ])
            return result([live])

        with patch.object(api_main, "run_ch_query", side_effect=fake):
            out = asyncio.run(api_main.list_deception_actions(session_id=None, limit=50))
        item = out["items"][0]
        self.assertEqual(out["live_delivery_count"], 1)
        self.assertEqual(out["environment_changed_count"], 1)
        self.assertEqual(item["reuse"]["other_sessions"], 1)
        self.assertEqual(len(item["reuse"]["sessions"]), 2)
        self.assertIn(f"'{p['access_key_id']}'", calls[1])
        self.assertNotIn("FINAL", calls[1])

    def test_reuse_failure_does_not_fail_the_list(self):
        p, _ = payload()
        live = {**dstore.build_live_delivery_row(p), "total_rows": 1}

        async def fake(sql, *a, **k):
            if "ARRAY JOIN" in sql:
                raise RuntimeError("boom")
            return result([live])

        with patch.object(api_main, "run_ch_query", side_effect=fake):
            out = asyncio.run(api_main.list_deception_actions(session_id=None, limit=50))
        self.assertTrue(out["reuse_unavailable"])
        self.assertIsNone(out["items"][0]["reuse"])

    def test_reuse_query_only_accepts_valid_key_ids(self):
        captured = []

        async def fake(sql, *a, **k):
            captured.append(sql)
            return result([])

        with patch.object(api_main, "run_ch_query", side_effect=fake):
            out = asyncio.run(api_main._honeytoken_reuse(["x') OR 1=1 --", "AKIA123"]))
        self.assertEqual(out, {})
        self.assertEqual(captured, [])

    def test_case_file_counts_live_deliveries(self):
        src = read("backend", "api", "main.py")
        self.assertIn('("decide", "apply", dstore.LIVE_ENDPOINT)', src)
        self.assertIn("served synthetic decoy credentials to this session", src)


class TestCowrieModuleSafety(unittest.TestCase):
    src = read("configs", "cowrie", "cowrie", "commands", "cd_honeytoken.py")

    def test_registers_no_commands_and_patches_only_when_enabled(self):
        self.assertIn("commands: dict = {}", self.src)
        tail = self.src[self.src.index("\nif ENABLED:"):]
        self.assertIn("HoneyPotFilesystem.file_contents = _file_contents", tail)
        for line in self.src.splitlines():
            if "HoneyPotFilesystem.file_contents = " in line or "HoneyPotCommand.__init__ = " in line:
                self.assertTrue(line.startswith("        "), line)  # inside the `if ENABLED:` branch

    def test_secret_part_is_never_logged_or_posted(self):
        # Only render() receives the secret key for output; log/dispatch/post get the payload.
        for call in re.findall(r"(?:_log\.\w+|events\.dispatch|deferToThread)\((.*?)\)\n", self.src, re.S):
            self.assertNotIn("secret_key", call)
        self.assertIn("k != \"session_id\"", self.src)

    def test_overwritten_files_are_served_as_written(self):
        self.assertIn("if data != core.PLACEHOLDER:", self.src)

    def test_image_installs_and_loads_the_module(self):
        dockerfile = read("configs", "cowrie", "cowrie", "Dockerfile")
        self.assertIn("commands/honeytoken_core.py", dockerfile)
        self.assertIn("commands/cd_honeytoken.py", dockerfile)
        self.assertIn('"cd_honeytoken",', dockerfile)

    def test_aws_command_sends_the_real_session_id(self):
        aws = read("configs", "cowrie", "cowrie", "commands", "aws.py")
        self.assertNotIn("getattr(self.protocol, 'id', 'unknown')", aws)
        self.assertIn("identity.get('session')", aws)


class TestComposeWiring(unittest.TestCase):
    def block(self, text, name):
        m = re.search(rf"\n  {name}:\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", text, re.S)
        return m.group(1)

    def test_off_by_default_and_token_shared(self):
        for f in ("docker-compose.yml", "docker-compose.oracle.yml"):
            text = read(f)
            cowrie = self.block(text, "cowrie-ssh")
            api = self.block(text, "backend-api")
            self.assertIn("CD_HONEYTOKENS=${CD_HONEYTOKENS:-off}", cowrie, f)
            self.assertIn("CD_HONEYTOKEN_SECRET=${CD_HONEYTOKEN_SECRET:-}", cowrie, f)
            self.assertIn("CD_DECEPTION_TOKEN=${CD_DECEPTION_TOKEN:-}", cowrie, f)
            self.assertIn("DECEPTION_LIVE_TOKEN=${CD_DECEPTION_TOKEN:-}", api, f)
            self.assertNotIn("CD_HONEYTOKEN_SECRET", api, f)  # the API never holds the key secret


if __name__ == "__main__":
    unittest.main()
