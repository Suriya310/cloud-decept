"""Rule attempts inside automatic orchestration carry their deterministic validation envelope.

Before: the four places that build a RULE_BASED TierAttempt (initial rule route,
stale evidence, secret shielding, terminal fallback) hard-coded validation_status
"VALID" and dropped the envelope the rule engine had produced, so analysis_runs
recorded fov_validation_status = null for every rule step.
"""
import json
import unittest
from unittest.mock import AsyncMock, MagicMock

from tests.test_cross_tier_orchestrator import (  # noqa: F401  (also applies its module stubs)
    GeminiHealthResult,
    OrchestrationReason,
    build_canonical_analysis_context,
    make_test_evidence_and_context,
    orchestrate_session_analysis,
)
from backend.api.analysis_run_store import build_analysis_run_row


def _providers(ollama_error=None, gemini_error=None):
    ollama = MagicMock()
    ollama.config = MagicMock(model="qwen2.5:1.5b")
    ollama.generate_json = AsyncMock(side_effect=ollama_error)
    gemini = MagicMock()
    gemini.config = MagicMock(primary_model="gemini-flash-latest")
    gemini.check_health_sync.return_value = GeminiHealthResult(
        status="CONFIGURED", primary_model="gemini-flash-latest",
        fallback_model="gemini-flash-lite-latest", api_key_configured=True)
    gemini.generate_json = AsyncMock(side_effect=gemini_error)
    return ollama, gemini


class TestRuleAttemptValidation(unittest.IsolatedAsyncioTestCase):
    def assert_deterministic_envelope(self, attempt, cfe):
        vr = attempt.validation_result
        self.assertIsNotNone(vr, "rule attempt must carry its validation envelope")
        self.assertEqual(vr["validation_source"], "DETERMINISTIC")
        self.assertEqual(attempt.validation_status, vr["validation_status"])
        self.assertEqual(vr["forensic_evidence_hash"], cfe.compute_forensic_evidence_hash())
        self.assertTrue(vr["validation_version"].startswith("fov-"))
        d = attempt.to_dict()
        self.assertEqual(d["attempted_provider"], "rule_engine")
        self.assertIsNone(d["answered_model"])  # deterministic tier: no model answered

    async def test_initial_rule_route(self):
        cfe, acx, fact_block, routing = make_test_evidence_and_context(score=1.2, tier="RULE_BASED")
        ollama, gemini = _providers()
        res = await orchestrate_session_analysis(
            canonical_evidence=cfe, analysis_context=acx, fact_block=fact_block,
            routing_decision=routing, ollama_provider=ollama, gemini_provider=gemini)
        self.assertEqual(len(res.attempts), 1)
        self.assert_deterministic_envelope(res.attempts[0], cfe)
        self.assertEqual(res.attempts[0].execution_status, "SUCCESS")
        self.assertEqual(res.metrics["validation_statuses"], [res.attempts[0].validation_status])
        ollama.generate_json.assert_not_called()
        gemini.generate_json.assert_not_called()

        # analysis_runs row now records the envelope's status for the rule step
        row = build_analysis_run_row("orchestrate", cfe.session_id if hasattr(cfe, "session_id") else "s",
                                     res.to_dict(), "fov-v1.1")
        a = json.loads(row["attempts"])[0]
        self.assertEqual(a["fov_validation_status"], "VALID")
        self.assertIsNotNone(a["fov_reason"])

    async def test_terminal_rule_fallback(self):
        cfe, acx, fact_block, routing = make_test_evidence_and_context(score=5.0, tier="LOCAL_LLM")
        ollama, gemini = _providers(TimeoutError("Ollama timeout"), RuntimeError("Gemini 500 server error"))
        res = await orchestrate_session_analysis(
            canonical_evidence=cfe, analysis_context=acx, fact_block=fact_block,
            routing_decision=routing, ollama_provider=ollama, gemini_provider=gemini)
        self.assertEqual(res.orchestration_reason, OrchestrationReason.ALL_GENERATIVE_TIERS_EXHAUSTED.value)
        terminal = res.attempts[-1]
        self.assertEqual(terminal.tier, "RULE_BASED")
        self.assert_deterministic_envelope(terminal, cfe)
        self.assertEqual(terminal.execution_status, "FALLBACK_RULE_BASED")

    async def test_secret_shielding_rule_path(self):
        cfe, acx, fact_block, routing = make_test_evidence_and_context(
            score=8.0, tier="CLOUD_LLM", include_secret=True)
        ollama, gemini = _providers()
        res = await orchestrate_session_analysis(
            canonical_evidence=cfe, analysis_context=acx, fact_block=fact_block,
            routing_decision=routing, ollama_provider=ollama, gemini_provider=gemini)
        self.assertEqual(res.orchestration_reason, OrchestrationReason.SECRET_VALIDATION_FAILED.value)
        self.assert_deterministic_envelope(res.attempts[0], cfe)
        gemini.generate_json.assert_not_called()

    async def test_stale_context_rule_path(self):
        cfe, acx, fact_block, routing = make_test_evidence_and_context(score=8.0, tier="CLOUD_LLM")
        stale_acx = build_canonical_analysis_context(
            forensic_evidence_hash="0" * 64,
            assessment_data={"threat_score": 10, "skill_level": 1, "verified_severity": "LOW"},
            bcs_result=8.0,
            routing_result=routing,
        )
        ollama, gemini = _providers()
        res = await orchestrate_session_analysis(
            canonical_evidence=cfe, analysis_context=stale_acx, fact_block=fact_block,
            routing_decision=routing, ollama_provider=ollama, gemini_provider=gemini)
        self.assertEqual(res.final_tier, "RULE_BASED")
        self.assert_deterministic_envelope(res.attempts[0], cfe)
        gemini.generate_json.assert_not_called()


if __name__ == "__main__":
    unittest.main()
