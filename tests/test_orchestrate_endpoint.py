"""Regression tests: /analysis/orchestrate must run cross-tier orchestration.

The endpoint called execute_session_analysis_endpoint() directly without
force_tier. Called outside FastAPI, the parameter's Query(None) default is a
truthy FieldInfo object, so it was treated as a forced tier and crashed with
"'Query' object has no attribute 'upper'" (HTTP 500 on every request).
"""
import ast
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "psycopg2", "psycopg2.pool"]:
    sys.modules.setdefault(mod, MagicMock())


class MockHTTPException(Exception):
    def __init__(self, status_code: int = 500, detail: str = ""):
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"{status_code}: {detail}")


fastapi_mock = sys.modules.setdefault("fastapi", MagicMock())
if isinstance(fastapi_mock, MagicMock):
    fastapi_mock.HTTPException = MockHTTPException
    fastapi_mock.FastAPI.return_value.get.side_effect = lambda *a, **kw: lambda f: f
    fastapi_mock.FastAPI.return_value.post.side_effect = lambda *a, **kw: lambda f: f

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

from backend.api import main as api_main  # noqa: E402

MAIN_PATH = os.path.join(REPO, "backend", "api", "main.py")
FASTAPI_PARAM_FUNCS = {"Query", "Body", "Header", "Path", "Depends", "Form", "File", "Cookie"}


class TestOrchestrateEndpoint(unittest.IsolatedAsyncioTestCase):
    async def test_orchestrate_passes_force_tier_none(self):
        with patch.object(api_main, "execute_session_analysis_endpoint", new=AsyncMock(return_value={"ok": 1})) as ep:
            res = await api_main.orchestrate_session_analysis_endpoint(session_id="abc123")
        self.assertEqual(res, {"ok": 1})
        ep.assert_awaited_once_with(session_id="abc123", force_tier=None)

    async def test_orchestrate_runs_orchestrator_not_forced_tier(self):
        orch_result = MagicMock()
        orch_result.to_dict.return_value = {"final_tier": "RULE_BASED"}
        case_file = {
            "session": {"session_id": "abc123"},
            "auth_attempts": [],
            "commands": [],
            "assessment": {},
            "threat_intel": None,
            "behavioral_complexity": 1.0,
            "analysis_routing": {"analysis_tier": "RULE_BASED", "provider": "rule_engine"},
        }
        fake_evidence = MagicMock()
        fake_evidence.compute_forensic_evidence_hash.return_value = "h"
        with patch.object(api_main, "get_session_case_file", new=AsyncMock(return_value=case_file)), \
             patch.object(api_main, "build_forensic_fact_block", return_value={}), \
             patch.object(api_main, "build_canonical_forensic_evidence", return_value=fake_evidence), \
             patch.object(api_main, "build_canonical_analysis_context", return_value=MagicMock()), \
             patch.object(api_main, "orchestrate_session_analysis", new=AsyncMock(return_value=orch_result)) as orch, \
             patch.object(api_main, "execute_session_analysis", new=AsyncMock()) as forced:
            res = await api_main.orchestrate_session_analysis_endpoint(session_id="abc123")
        self.assertEqual(res, {"final_tier": "RULE_BASED"})
        orch.assert_awaited_once()
        forced.assert_not_awaited()


class TestDirectEndpointCalls(unittest.TestCase):
    def test_direct_calls_supply_all_fastapi_default_params(self):
        """Any in-module call to an endpoint function must pass every parameter
        whose default is a FastAPI marker (Query/Body/...), since that default is
        only resolved when FastAPI handles the request."""
        tree = ast.parse(open(MAIN_PATH, encoding="utf-8").read())
        marker_params = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args.args
                defaults = node.args.defaults
                positional = list(zip(args[len(args) - len(defaults):], defaults))
                kwonly = [(a, d) for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults) if d is not None]
                names = [
                    a.arg for a, d in positional + kwonly
                    if isinstance(d, ast.Call) and getattr(d.func, "id", None) in FASTAPI_PARAM_FUNCS
                ]
                if names:
                    marker_params[node.name] = (names, [a.arg for a in args])
        problems = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", None)
            if name not in marker_params:
                continue
            needed, ordered = marker_params[name]
            passed = {kw.arg for kw in node.keywords}
            passed |= set(ordered[: len(node.args)])
            missing = [p for p in needed if p not in passed]
            if missing:
                problems.append(f"line {node.lineno}: {name}() missing {missing}")
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
