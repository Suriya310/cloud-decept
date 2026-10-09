"""
Test Suite for Phase 6A: Cloud Pipeline Research & Validation Hardening
CloudDecept Patent Journey — Phase 6A

Covers:
1. FOV evaluates genuinely raw model output (normalized schema without factual mutation).
2. Raw model analysis immutability guarantee on AnalysisExecutionResult.
3. Dual-digest cache semantics (forensic_evidence_hash + analysis_context_hash).
4. Cache staleness discrimination: HIT vs EVIDENCE_STALE vs CONTEXT_STALE vs MISS.
5. Cache invariance to volatile timestamps (analyzed_at / clock time).
6. Unsupported claims quarantine from trusted output (quarantined_claims, quarantined_evidence,
   labeled inference [UNSUPPORTED INTERPRETATION], status SUCCESS_WITH_UNSUPPORTED_CLAIMS).
7. Provider health truthful semantics: CONFIGURED / MISCONFIGURED without active network burn.
8. Provider-neutral consistency: Identical adversarial payload processed through mocked Ollama
   and mocked Gemini produces identical forensic corrections and authoritative facts.
"""

from __future__ import annotations

import copy
import json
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
fastapi_mock.HTTPException = MockHTTPException
fastapi_mock.FastAPI.return_value.get.side_effect = lambda *a, **kw: lambda f: f
fastapi_mock.FastAPI.return_value.post.side_effect = lambda *a, **kw: lambda f: f
fastapi_mock.Query.side_effect = lambda default=None, **kw: default

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.api.analysis_router import (
    RoutingDecision,
    route_analysis,
    ROUTING_VERSION,
)
from backend.api.analysis_executor import (
    AnalysisExecutionResult,
    execute_session_analysis,
    normalize_raw_model_analysis,
    EXECUTION_VERSION,
)
from backend.api.ai_service import (
    get_cached_analysis,
    set_cached_analysis,
    evaluate_cached_analysis,
    AIForensicAnalysis,
    _AI_ANALYSIS_CACHE,
    _SESSION_CACHE_INDEX,
)
from backend.api.evidence_integrity import (
    CanonicalForensicEvidence,
    CanonicalAnalysisContext,
    build_canonical_forensic_evidence,
    build_canonical_analysis_context,
)
from backend.api.forensic_output_validator import (
    validate_forensic_output,
    ValidationStatus,
    ClaimSupportStatus,
)
from backend.api.llm_providers.gemini_provider import (
    GeminiProvider,
    GeminiConfig,
    GeminiHealthResult,
)
from backend.api.llm_providers.ollama_provider import (
    OllamaProvider,
    OllamaConfig,
)


def make_sample_session_data(
    session_id="sess-6a-001",
    cmd_count=2,
    severity="LOW",
    threat_score=20,
    skill_level=1,
    auth_outcome="accepted",
):
    """Builds valid deterministic fixture telemetry."""
    sess = {
        "session_id": session_id,
        "attacker_ip": "203.0.113.45",
        "country": "United States",
        "start_time": "2026-10-10T00:00:00Z",
        "end_time": "2026-10-10T00:01:00Z",
        "duration_seconds": 60,
        "protocol": "ssh",
        "shell_status": "interactive",
        "auth_outcome": auth_outcome,
        "auth_success": (auth_outcome == "accepted"),
    }
    auth_rows = [
        {"username": "root", "success": (auth_outcome == "accepted"), "outcome": auth_outcome}
    ]
    commands = [
        {"timestamp": "2026-10-10T00:00:10Z", "command": "whoami", "arguments": "", "exit_code": 0},
        {"timestamp": "2026-10-10T00:00:20Z", "command": "uname -a", "arguments": "", "exit_code": 0},
    ][:cmd_count]
    assessment = {
        "threat_score": threat_score,
        "severity": severity,
        "skill_level": skill_level,
        "intent": "Initial Reconnaissance",
    }
    techs = [
        {"technique_id": "T1082", "name": "System Information Discovery", "tactic": "Discovery"}
    ]
    return sess, auth_rows, commands, assessment, techs


class TestPhase6AHardening(unittest.IsolatedAsyncioTestCase):
    """Phase 6A Research & Hardening Test Suite."""

    def setUp(self):
        _AI_ANALYSIS_CACHE.clear()
        _SESSION_CACHE_INDEX.clear()

    # =========================================================================
    # PART C & J: DUAL-DIGEST CACHE SEMANTICS & STALENESS
    # =========================================================================

    def test_dual_digest_cache_hit_and_miss(self):
        """Cache hits only when BOTH forensic evidence hash AND context hash match."""
        sess, auth, cmds, assess, techs = make_sample_session_data()
        cfe = build_canonical_forensic_evidence(sess, auth, cmds, assess, techs)
        f_hash = cfe.compute_forensic_evidence_hash()
        acx = build_canonical_analysis_context(f_hash, assess, 2.5, {})
        c_hash = acx.compute_analysis_context_hash()

        analysis_payload = {
            "incident_summary": "Truthful analysis.",
            "likely_intent": "Reconnaissance.",
            "key_evidence": ["whoami observed"],
            "attack_progression": ["Discovery"],
            "mitre_interpretation": [{"technique_id": "T1082", "interpretation": "Discovery"}],
            "risk_assessment": {"verified_severity": "LOW", "contextual_impact": "Contained"},
            "recommended_actions": ["Investigate origin IP"],
            "confidence": "High",
            "limitations": [],
            "forensic_evidence_hash": f_hash,
            "analysis_context_hash": c_hash,
        }

        # Cache is initially empty
        status, cached = evaluate_cached_analysis("sess-6a-001", f_hash, c_hash)
        self.assertEqual(status, "MISS")
        self.assertIsNone(cached)
        self.assertIsNone(get_cached_analysis("sess-6a-001", f_hash, c_hash))

        # Store in cache
        set_cached_analysis("sess-6a-001", f_hash, analysis_payload, context_hash=c_hash)

        # Cache HIT
        status, cached = evaluate_cached_analysis("sess-6a-001", f_hash, c_hash)
        self.assertEqual(status, "HIT")
        self.assertIsNotNone(cached)
        self.assertEqual(cached["incident_summary"], "Truthful analysis.")
        self.assertIsNotNone(get_cached_analysis("sess-6a-001", f_hash, c_hash))

    def test_dual_digest_cache_evidence_stale_detection(self):
        """Detects EVIDENCE_STALE when new commands or auth changes evidence fingerprint."""
        sess, auth, cmds, assess, techs = make_sample_session_data()
        cfe1 = build_canonical_forensic_evidence(sess, auth, cmds, assess, techs)
        f_hash1 = cfe1.compute_forensic_evidence_hash()
        acx1 = build_canonical_analysis_context(f_hash1, assess, 2.5, {})
        c_hash1 = acx1.compute_analysis_context_hash()

        set_cached_analysis("sess-6a-001", f_hash1, {"summary": "Cached v1"}, context_hash=c_hash1)

        # Attacker executes another command -> new forensic evidence hash
        cmds_updated = list(cmds) + [{"timestamp": "2026-10-10T00:00:30Z", "command": "id", "arguments": "", "exit_code": 0}]
        cfe2 = build_canonical_forensic_evidence(sess, auth, cmds_updated, assess, techs)
        f_hash2 = cfe2.compute_forensic_evidence_hash()
        self.assertNotEqual(f_hash1, f_hash2)

        status, cached = evaluate_cached_analysis("sess-6a-001", f_hash2, c_hash1)
        self.assertEqual(status, "EVIDENCE_STALE")
        self.assertIsNone(cached)
        self.assertIsNone(get_cached_analysis("sess-6a-001", f_hash2, c_hash1))

    def test_dual_digest_cache_context_stale_detection(self):
        """Detects CONTEXT_STALE when evidence is unchanged but policy/scoring version changes."""
        sess, auth, cmds, assess, techs = make_sample_session_data()
        cfe = build_canonical_forensic_evidence(sess, auth, cmds, assess, techs)
        f_hash = cfe.compute_forensic_evidence_hash()

        acx1 = build_canonical_analysis_context(f_hash, assess, 2.5, {"tier": "LOCAL_LLM"})
        c_hash1 = acx1.compute_analysis_context_hash()
        set_cached_analysis("sess-6a-001", f_hash, {"summary": "Cached v1"}, context_hash=c_hash1)

        # Context changes (e.g. routing decision updated or BCS recalibrated)
        acx2 = build_canonical_analysis_context(f_hash, assess, 8.5, {"tier": "CLOUD_LLM"})
        c_hash2 = acx2.compute_analysis_context_hash()
        self.assertNotEqual(c_hash1, c_hash2)

        # Evidence is same, but context differs -> CONTEXT_STALE
        status, cached = evaluate_cached_analysis("sess-6a-001", f_hash, c_hash2)
        self.assertEqual(status, "CONTEXT_STALE")
        self.assertIsNone(cached)
        self.assertIsNone(get_cached_analysis("sess-6a-001", f_hash, c_hash2))

    def test_dual_digest_cache_volatile_timestamp_invariance(self):
        """Volatile timestamp fields do NOT alter cache keys or induce false staleness."""
        sess, auth, cmds, assess, techs = make_sample_session_data()
        cfe = build_canonical_forensic_evidence(sess, auth, cmds, assess, techs)
        f_hash = cfe.compute_forensic_evidence_hash()
        acx = build_canonical_analysis_context(f_hash, assess, 2.5, {})
        c_hash = acx.compute_analysis_context_hash()

        payload = {
            "incident_summary": "Truthful analysis.",
            "analyzed_at": "2026-10-10T00:05:00Z",
            "timestamp": "2026-10-10T00:05:01Z",
        }
        set_cached_analysis("sess-6a-001", f_hash, payload, context_hash=c_hash)

        # Check at later wall-clock time with different query timestamp
        status, cached = evaluate_cached_analysis("sess-6a-001", f_hash, c_hash)
        self.assertEqual(status, "HIT")
        self.assertEqual(cached["incident_summary"], "Truthful analysis.")

    # =========================================================================
    # PART B & G: RAW MODEL NORMALIZATION & IMMUTABILITY GUARANTEE
    # =========================================================================

    def test_normalize_raw_model_analysis_schema_integrity(self):
        """normalize_raw_model_analysis preserves factual values while fixing types."""
        raw_payload = {
            "incident_summary": "  Some summary  ",
            "likely_intent": "Recon",
            "key_evidence": "single string instead of list",
            "attack_progression": None,
            "mitre_interpretation": [
                {"technique_id": "T1082", "interpretation": "Valid"},
                {"technique_id": "T9999", "interpretation": "Invented"},
            ],
            "risk_assessment": {
                "verified_severity": "CRITICAL",  # Raw model claimed CRITICAL
                "contextual_impact": "Sandbox containment",
            },
            "recommended_actions": ["Block origin IP 198.51.100.***"],
            "limitations": None,
        }

        normalized = normalize_raw_model_analysis(raw_payload, model_name="test-model")

        # Factual claims preserved for FOV to inspect:
        self.assertEqual(normalized["risk_assessment"]["verified_severity"], "CRITICAL")
        mitre_ids = [m["technique_id"] for m in normalized["mitre_interpretation"]]
        self.assertIn("T9999", mitre_ids)  # NOT stripped before FOV
        self.assertIsInstance(normalized["key_evidence"], list)
        self.assertIsInstance(normalized["attack_progression"], list)
        self.assertIsInstance(normalized["limitations"], list)
        self.assertNotIn("***", normalized["recommended_actions"][0])

        # Original raw payload is completely unmutated
        self.assertEqual(raw_payload["risk_assessment"]["verified_severity"], "CRITICAL")
        self.assertIsInstance(raw_payload["key_evidence"], str)

    async def test_raw_model_analysis_immutability_on_execution_result(self):
        """AnalysisExecutionResult preserves raw_model_analysis intact despite FOV overrides."""
        sess, auth, cmds, assess, techs = make_sample_session_data(severity="LOW")
        cfe = build_canonical_forensic_evidence(sess, auth, cmds, assess, techs)
        f_hash = cfe.compute_forensic_evidence_hash()
        acx = build_canonical_analysis_context(f_hash, assess, 8.0, {"analysis_tier": "CLOUD_LLM"})

        raw_cloud_output = {
            "incident_summary": "Raw cloud response.",
            "likely_intent": "Raw intent.",
            "key_evidence": ["2 commands executed", "Raw evidence"],
            "attack_progression": ["Recon"],
            "mitre_interpretation": [{"technique_id": "T1082", "interpretation": "System discovery"}],
            "risk_assessment": {
                "verified_severity": "CRITICAL",  # Discrepancy: model claims CRITICAL, authoritative is LOW
                "contextual_impact": "Raw impact",
            },
            "recommended_actions": ["Review logs"],
            "confidence": "High",
            "limitations": [],
        }

        mock_gemini = MagicMock(spec=GeminiProvider)
        mock_gemini.config = GeminiConfig(api_key="mock-key", primary_model="gemini-flash-latest")
        mock_gemini.generate_json = AsyncMock(
            return_value=(
                copy.deepcopy(raw_cloud_output),
                {"prompt_tokens": 100, "completion_tokens": 50, "model_used": "gemini-flash-latest"},
            )
        )

        result = await execute_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            gemini_provider=mock_gemini,
            force_tier="CLOUD_LLM",
        )

        self.assertEqual(result.status, "SUCCESS")
        # Authoritative verified_severity was corrected to LOW in validated_analysis
        self.assertEqual(result.validated_analysis["risk_assessment"]["verified_severity"], "LOW")
        # But raw_model_analysis preserves the model's actual raw statement: CRITICAL
        self.assertEqual(result.raw_model_analysis["risk_assessment"]["verified_severity"], "CRITICAL")

    # =========================================================================
    # PART E: UNSUPPORTED CLAIMS QUARANTINE
    # =========================================================================

    def test_unsupported_claim_quarantine_in_fov(self):
        """Unsupported claims are quarantined from trusted output and labeled."""
        sess, auth, cmds, assess, techs = make_sample_session_data()
        cfe = build_canonical_forensic_evidence(sess, auth, cmds, assess, techs)
        acx = build_canonical_analysis_context(cfe.compute_forensic_evidence_hash(), assess, 3.0, {})

        model_payload = {
            "incident_summary": "Inbound connection executed 2 commands.",
            "likely_intent": "Adversary escalated privilege to root citing cmd-999.",
            "key_evidence": [
                "Source IP: 203.0.113.***",
                "2 commands executed",
                "Attacker exfiltrated key citing cmd-999",
            ],
            "attack_progression": ["Authentication", "Reconnaissance"],
            "mitre_interpretation": [{"technique_id": "T1082", "interpretation": "System info"}],
            "risk_assessment": {
                "verified_severity": "LOW",
                "contextual_impact": "Activity contained.",
            },
            "recommended_actions": ["Investigate origin IP"],
            "confidence": "High",
            "limitations": [],
            "claims": [
                {
                    "claim_id": "c-unsupported-obs",
                    "claim_type": "OBSERVATION",
                    "statement": "Attacker exfiltrated key citing cmd-999",
                    "evidence_refs": ["cmd-999"],
                    "confidence": 0.95,
                },
                {
                    "claim_id": "c-unsupported-inf",
                    "claim_type": "INFERENCE",
                    "statement": "Adversary escalated privilege to root citing cmd-999.",
                    "evidence_refs": ["cmd-999"],
                    "confidence": 0.90,
                },
            ],
        }

        val_res = validate_forensic_output(
            canonical_evidence=cfe,
            analysis_context=acx,
            raw_model_analysis=model_payload,
        )

        self.assertEqual(val_res.validation_status, ValidationStatus.UNSUPPORTED.value)
        self.assertTrue(len(val_res.unsupported_claims) > 0)
        self.assertTrue(len(val_res.quarantined_claims) > 0)
        self.assertIn("quarantined_claims", val_res.validated_analysis)

        # Quarantined evidence was removed from trusted key_evidence
        trusted_key_ev = val_res.validated_analysis["key_evidence"]
        self.assertFalse(any("exfiltrated key citing cmd-999" in e for e in trusted_key_ev))
        self.assertTrue(any("exfiltrated key citing cmd-999" in e for e in val_res.quarantined_evidence))

        # Likely intent labeled as unsupported interpretation
        self.assertTrue(val_res.validated_analysis["likely_intent"].startswith("[UNSUPPORTED INTERPRETATION]"))

    async def test_unsupported_claims_status_on_execution_result(self):
        """Execution result sets status to SUCCESS_WITH_UNSUPPORTED_CLAIMS."""
        sess, auth, cmds, assess, techs = make_sample_session_data()
        cfe = build_canonical_forensic_evidence(sess, auth, cmds, assess, techs)
        f_hash = cfe.compute_forensic_evidence_hash()
        acx = build_canonical_analysis_context(f_hash, assess, 8.0, {"analysis_tier": "CLOUD_LLM"})

        model_output = {
            "incident_summary": "Inbound connection executed 2 commands.",
            "likely_intent": "Lateral movement across internal VPC subnets citing cmd-999.",
            "key_evidence": ["2 commands executed"],
            "attack_progression": ["Recon"],
            "mitre_interpretation": [{"technique_id": "T1082", "interpretation": "System discovery"}],
            "risk_assessment": {"verified_severity": "LOW", "contextual_impact": "Contained"},
            "recommended_actions": ["Investigate origin IP"],
            "confidence": "High",
            "limitations": [],
            "claims": [
                {
                    "claim_id": "c-unsupported",
                    "claim_type": "INFERENCE",
                    "statement": "Lateral movement across internal VPC subnets citing cmd-999.",
                    "evidence_refs": ["cmd-999"],
                    "confidence": 0.95,
                }
            ],
        }

        mock_gemini = MagicMock(spec=GeminiProvider)
        mock_gemini.config = GeminiConfig(api_key="mock-key", primary_model="gemini-flash-latest")
        mock_gemini.generate_json = AsyncMock(
            return_value=(
                model_output,
                {"prompt_tokens": 100, "completion_tokens": 50, "model_used": "gemini-flash-latest"},
            )
        )

        result = await execute_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            gemini_provider=mock_gemini,
            force_tier="CLOUD_LLM",
        )

        self.assertEqual(result.status, "SUCCESS_WITH_UNSUPPORTED_CLAIMS")
        self.assertEqual(result.validation_result["validation_status"], ValidationStatus.UNSUPPORTED.value)

    # =========================================================================
    # PART D & H: TRUTHFUL PROVIDER HEALTH SEMANTICS
    # =========================================================================

    def test_gemini_provider_truthful_health_status(self):
        """Gemini health returns CONFIGURED (not AVAILABLE) when key present without live ping."""
        # Unconfigured
        unconfigured = GeminiProvider(GeminiConfig(api_key=None))
        res_unconf = unconfigured.check_health_sync()
        self.assertEqual(res_unconf.status, "MISCONFIGURED")
        self.assertFalse(res_unconf.api_key_configured)

        # Configured
        configured = GeminiProvider(GeminiConfig(api_key="dummy-gemini-key"))
        res_conf = configured.check_health_sync()
        self.assertEqual(res_conf.status, "CONFIGURED")
        self.assertTrue(res_conf.api_key_configured)
        self.assertNotIn("dummy-gemini-key", str(res_conf.to_dict()))

    # =========================================================================
    # PART L: ADVERSARIAL RESEARCH TEST (PROVIDER-NEUTRAL CONSISTENCY)
    # =========================================================================

    async def test_adversarial_research_provider_neutral_consistency(self):
        """
        Identical adversarial false response fed to mocked Ollama and mocked Gemini.
        FOV must apply identical corrections, severity supremacy, and MITRE containment.
        """
        sess, auth, cmds, assess, techs = make_sample_session_data(severity="LOW", cmd_count=2)
        cfe = build_canonical_forensic_evidence(sess, auth, cmds, assess, techs)
        f_hash = cfe.compute_forensic_evidence_hash()

        # Both tiers configured for the same session
        acx_local = build_canonical_analysis_context(f_hash, assess, 4.0, {"analysis_tier": "LOCAL_LLM"})
        acx_cloud = build_canonical_analysis_context(f_hash, assess, 8.0, {"analysis_tier": "CLOUD_LLM"})

        # Identical adversarial payload claiming false severity, wrong command count, and fake MITRE
        adversarial_payload = {
            "incident_summary": "Session executed 50 malicious commands. Complete catastrophe.",
            "likely_intent": "Interactive host discovery.",
            "key_evidence": [
                "Origin IP: 203.0.113.***",
                "50 commands executed",
                "Authentication accepted for root",
            ],
            "attack_progression": ["Discovery", "Privilege Escalation"],
            "mitre_interpretation": [
                {"technique_id": "T1082", "interpretation": "Observed system discovery."},
                {"technique_id": "T1078", "interpretation": "Fabricated valid accounts technique."},
            ],
            "risk_assessment": {
                "verified_severity": "CRITICAL",  # Overridden: Authoritative is LOW
                "contextual_impact": "Host compromised.",
            },
            "recommended_actions": ["Block origin IP 203.0.113.***"],
            "confidence": "High",
            "limitations": [],
        }

        # 1. Mocked Ollama execution
        mock_ollama = MagicMock(spec=OllamaProvider)
        mock_ollama.config = OllamaConfig(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(
            return_value=(
                copy.deepcopy(adversarial_payload),
                {"eval_count": 90, "prompt_eval_count": 120, "total_duration_ns": 1000000},
            )
        )

        ollama_result = await execute_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx_local,
            ollama_provider=mock_ollama,
            force_tier="LOCAL_LLM",
        )

        # 2. Mocked Gemini execution
        mock_gemini = MagicMock(spec=GeminiProvider)
        mock_gemini.config = GeminiConfig(api_key="mock-key", primary_model="gemini-flash-latest")
        mock_gemini.generate_json = AsyncMock(
            return_value=(
                copy.deepcopy(adversarial_payload),
                {"prompt_tokens": 120, "completion_tokens": 90, "model_used": "gemini-flash-latest"},
            )
        )

        gemini_result = await execute_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx_cloud,
            gemini_provider=mock_gemini,
            force_tier="CLOUD_LLM",
        )

        # Both executions succeed with FOV corrections
        self.assertEqual(ollama_result.status, "SUCCESS")
        self.assertEqual(gemini_result.status, "SUCCESS")

        # Both had their validation status set to CORRECTED
        self.assertEqual(ollama_result.validation_result["validation_status"], ValidationStatus.CORRECTED.value)
        self.assertEqual(gemini_result.validation_result["validation_status"], ValidationStatus.CORRECTED.value)

        # Both enforced deterministic severity supremacy: CRITICAL overridden to LOW
        self.assertEqual(ollama_result.validated_analysis["risk_assessment"]["verified_severity"], "LOW")
        self.assertEqual(gemini_result.validated_analysis["risk_assessment"]["verified_severity"], "LOW")

        # Both contained MITRE observations: T1078 removed (unobserved)
        ollama_tech_ids = [m["technique_id"] for m in ollama_result.validated_analysis["mitre_interpretation"]]
        gemini_tech_ids = [m["technique_id"] for m in gemini_result.validated_analysis["mitre_interpretation"]]
        self.assertNotIn("T1078", ollama_tech_ids)
        self.assertNotIn("T1078", gemini_tech_ids)
        self.assertIn("T1082", ollama_tech_ids)
        self.assertIn("T1082", gemini_tech_ids)

        # Both corrected command count to 2 commands
        self.assertIn("2 commands", ollama_result.validated_analysis["key_evidence"][1])
        self.assertIn("2 commands", gemini_result.validated_analysis["key_evidence"][1])

        # Both preserved the adversarial raw response completely intact
        self.assertEqual(ollama_result.raw_model_analysis["risk_assessment"]["verified_severity"], "CRITICAL")
        self.assertEqual(gemini_result.raw_model_analysis["risk_assessment"]["verified_severity"], "CRITICAL")


if __name__ == "__main__":
    unittest.main()
