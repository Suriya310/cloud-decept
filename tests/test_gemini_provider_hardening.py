"""Gemini provider: key in header (not URL), error-body diagnostics, retry logging."""
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.api.llm_providers import gemini_provider as gp  # noqa: E402

KEY = "test-key-NOT-REAL-123"


def ok_resp(obj):
    payload = {"candidates": [{"content": {"parts": [{"text": json.dumps(obj)}]}}],
               "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15}}
    r = MagicMock()
    r.read.return_value = json.dumps(payload).encode()
    cm = MagicMock()
    cm.__enter__.return_value = r
    return cm


def http_err(code, body):
    fp = io.BytesIO(body.encode()) if body is not None else None
    return urllib.error.HTTPError("https://example.invalid/x", code, "err", {}, fp)


class TestKeyPlacement(unittest.TestCase):
    def test_key_sent_in_header_not_url(self):
        seen = {}

        def fake(req, timeout=None):
            seen["url"] = req.full_url
            seen["headers"] = {k.lower(): v for k, v in req.header_items()}
            return ok_resp({"a": 1})

        p = gp.GeminiProvider(gp.GeminiConfig(api_key=KEY))
        with patch("urllib.request.urlopen", side_effect=fake):
            data, metrics = p.generate_json_sync("sys", "user")
        self.assertEqual(data, {"a": 1})
        self.assertNotIn(KEY, seen["url"])
        self.assertNotIn("key=", seen["url"])
        self.assertEqual(seen["headers"].get("x-goog-api-key"), KEY)
        self.assertTrue(seen["url"].endswith(":generateContent"))


class TestErrorDetail(unittest.TestCase):
    def test_google_error_status_and_message(self):
        body = json.dumps({"error": {"code": 503, "status": "UNAVAILABLE", "message": "The model is overloaded."}})
        d = gp._http_error_detail(http_err(503, body), KEY)
        self.assertIn("status=UNAVAILABLE", d)
        self.assertIn("overloaded", d)

    def test_key_redacted_and_truncated(self):
        d = gp._http_error_detail(http_err(500, f"weird {KEY} " + "x" * 1000), KEY)
        self.assertNotIn(KEY, d)
        self.assertIn("<redacted>", d)
        self.assertLessEqual(len(d), 300)

    def test_missing_body_is_safe(self):
        self.assertEqual(gp._http_error_detail(http_err(503, None), KEY), "")

    def test_detail_logged_on_retryable_error(self):
        body = json.dumps({"error": {"status": "UNAVAILABLE", "message": "overloaded"}})
        p = gp.GeminiProvider(gp.GeminiConfig(api_key=KEY, max_retries=0, fallback_model="gemini-flash-latest"))
        with patch("urllib.request.urlopen", side_effect=http_err(503, body)), \
             patch.object(gp.time, "sleep"), \
             self.assertLogs("backend-api.llm-providers.gemini", level="WARNING") as logs:
            with self.assertRaises(RuntimeError):
                p.generate_json_sync("sys", "user")
        joined = "\n".join(logs.output)
        self.assertIn("status=UNAVAILABLE", joined)
        self.assertNotIn(KEY, joined)


class TestTimeoutExhaustionLogged(unittest.TestCase):
    def test_exhausted_timeouts_are_logged(self):
        p = gp.GeminiProvider(gp.GeminiConfig(api_key=KEY, max_retries=1, fallback_model="gemini-flash-latest", timeout_seconds=7))
        with patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")), \
             patch.object(gp.time, "sleep"), \
             self.assertLogs("backend-api.llm-providers.gemini", level="WARNING") as logs:
            with self.assertRaises(TimeoutError):
                p.generate_json_sync("sys", "user")
        self.assertTrue(any("Exhausted retries" in line and "timeout=7" in line for line in logs.output))

    def test_timeout_env(self):
        with patch.dict(os.environ, {"GEMINI_TIMEOUT_SECONDS": "60"}, clear=False):
            self.assertEqual(gp.GeminiConfig.from_env().timeout_seconds, 60.0)


if __name__ == "__main__":
    unittest.main()
