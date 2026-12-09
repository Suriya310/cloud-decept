"""Regression: dashboard "Analyze with AI" returned HTTP 500 while the backend succeeded.

2026-12-08 15:58 UTC, session 3de30cd4df6f: the dashboard proxies /api/backend/* to
backend-api through a Next.js rewrite. Next 14 cuts proxied requests after 30 s unless
experimental.proxyTimeout is set. Gemini's primary model returned 503s and timed out, the
fallback model answered and validated after 119 s, but the proxy had already hung up
(ECONNRESET) and the browser saw "API Error: 500 - Internal Server Error".

The dashboard proxy timeout must exceed the backend's worst-case Gemini time.
"""
import os
import re
import sys
import unittest
from unittest.mock import MagicMock

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "psycopg2", "psycopg2.pool"]:
    sys.modules.setdefault(mod, MagicMock())

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api.llm_providers.gemini_provider import (  # noqa: E402
    DEFAULT_GEMINI_BACKOFF_FACTOR, DEFAULT_GEMINI_MAX_RETRIES, DEFAULT_GEMINI_TIMEOUT,
)

NEXT_DEFAULT_PROXY_TIMEOUT_MS = 30_000  # next/dist/server/lib/router-utils/proxy-request.js
OBSERVED_BACKEND_SECONDS = 119.2        # analysis_runs row for 3de30cd4df6f


def _read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as f:
        return f.read()


def dashboard_proxy_timeout_ms() -> int:
    # Since G9a the proxy is a route handler; the ai-analysis allow-list rule carries the timeout.
    src = _read("apps", "dashboard", "src", "lib", "server", "proxyAllowlist.ts")
    m = re.search(r"/ai-analysis`, \{ timeoutMs: ([0-9_]+) \}", src)
    return int(m.group(1).replace("_", "")) if m else NEXT_DEFAULT_PROXY_TIMEOUT_MS


def deployed_gemini_timeout_seconds() -> float:
    """GEMINI_TIMEOUT_SECONDS from the Oracle compose override (the live deployment)."""
    m = re.search(r"GEMINI_TIMEOUT_SECONDS=([0-9.]+)", _read("docker-compose.oracle.yml"))
    return float(m.group(1)) if m else DEFAULT_GEMINI_TIMEOUT


def gemini_worst_case_seconds(timeout_s: float, retries: int = DEFAULT_GEMINI_MAX_RETRIES,
                              backoff: float = DEFAULT_GEMINI_BACKOFF_FACTOR, models: int = 2) -> float:
    """Every try on both models runs to the timeout, plus the backoff sleeps."""
    sleeps = sum((backoff ** n) * 0.5 for n in range(1, retries + 1))
    return models * ((retries + 1) * timeout_s + sleeps)


class TestDashboardProxyTimeout(unittest.TestCase):
    def test_proxy_outlasts_observed_failure(self):
        self.assertGreater(dashboard_proxy_timeout_ms() / 1000, OBSERVED_BACKEND_SECONDS)

    def test_proxy_outlasts_worst_case_gemini(self):
        worst = gemini_worst_case_seconds(deployed_gemini_timeout_seconds())
        self.assertGreater(dashboard_proxy_timeout_ms() / 1000, worst,
                           f"proxy timeout must exceed worst-case Gemini time ({worst:.0f}s)")

    def test_worst_case_formula(self):
        # 2 models x 3 tries x 60 s + 2 x (0.75 + 1.125) s of backoff
        self.assertAlmostEqual(gemini_worst_case_seconds(60.0), 363.75)


if __name__ == "__main__":
    unittest.main()
