"""
Test Suite for Deterministic Cross-Tier Analysis Orchestration (CTO v1)
Phase 7 — CloudDecept Patent Research Module

Tests:
Part P: Initial RULE_BASED route remains cheap (0 Ollama, 0 Gemini, 1 rule attempt).
Part Q: Local success path (Ollama VALID / CORRECTED -> accepted LOCAL_LLM, 0 Gemini).
Part R: Local -> Cloud escalation:
  - Scenario A: Ollama timeout -> Gemini VALID -> final CLOUD_LLM.
  - Scenario B: Ollama FOV REJECTED -> Gemini VALID -> final CLOUD_LLM.
  - Scenario C: Ollama unusable UNSUPPORTED -> Gemini VALID -> final CLOUD_LLM.
  - Scenario D: Ollama usable UNSUPPORTED -> accepted LOCAL_LLM, 0 Gemini.
Part S: Cloud -> Local de-escalation:
  - Scenario A: Gemini timeout/429 -> Ollama VALID -> final LOCAL_LLM.
  - Scenario B: Gemini FOV REJECTED -> Ollama CORRECTED -> final LOCAL_LLM.
  - Scenario C: Gemini usable UNSUPPORTED -> accepted CLOUD_LLM, 0 Ollama.
Part T: Full failure cascade:
  - Initial LOCAL: Ollama fails + Gemini fails -> terminal RULE_BASED (ALL_GENERATIVE_TIERS_EXHAUSTED).
  - Initial CLOUD: Gemini fails + Ollama fails -> terminal RULE_BASED (ALL_GENERATIVE_TIERS_EXHAUSTED).
Part U: Secret validation failure -> 0 generative calls, terminal RULE_BASED (SECRET_VALIDATION_FAILED).
Part V: Stale evidence/context -> terminal RULE_BASED (CONTEXT_STALE), zero provider retries.
Part W: Provider availability -> unconfigured Gemini skipped without network quota waste.
Part X: Gemini internal model fallback -> counts as 1 CLOUD attempt with provider_fallback_used=True.
Part Y: Strict loop prevention proof (DAG, attempted_tiers <= 2, no repeats).
Part Z: Model confidence adversarial test (high confidence rejected; low confidence accepted).
Part AA: Story A (9707d005efc0, BCS=7.99, severity=MEDIUM) orchestration cases A-E.
Part L: Cache context consequence (local_to_cloud=True vs False alters context hash).
Part AB: Research metrics contract validation.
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
    RouterThresholds,
    ROUTING_VERSION,
)
from backend.api.behavior_complexity import (
    compute_behavioral_complexity,
    SCORING_VERSION as BCS_SCORING_VERSION,
)
from backend.api.evidence_integrity import (
    CanonicalForensicEvidence,
    CanonicalAnalysisContext,
    AnalysisEvidenceView,
    create_analysis_evidence_view,
    build_canonical_forensic_evidence,
    build_canonical_analysis_context,
    SecurityError,
    EVIDENCE_SCHEMA_VERSION,
    ANALYSIS_CONTEXT_VERSION,
    ANALYSIS_EVIDENCE_VERSION,
)
from backend.api.forensic_output_validator import (
    validate_forensic_output,
    ValidationStatus,
    ForensicValidationResult,
    VALIDATION_VERSION,
)
from backend.api.analysis_executor import (
    AnalysisExecutionResult,
    execute_session_analysis,
    EXECUTION_VERSION,
)
from backend.api.cross_tier_orchestrator import (
    orchestrate_session_analysis,
    check_staleness,
    is_validated_output_usable,
    OrchestrationResult,
    OrchestrationReason,
    OrchestrationConfig,
    TierAttempt,
    ORCHESTRATION_VERSION,
)
from backend.api.llm_providers.gemini_provider import GeminiHealthResult


def make_mock_metrics(model="qwen2.5:1.5b", fallback_used=False):
    return {
        "prompt_tokens": 400,
        "completion_tokens": 150,
        "total_tokens": 550,
        "eval_count": 50,
        "model_used": model,
        "retry_count": 0,
        "provider_fallback_used": fallback_used,
        "duration_ms": 200.0,
    }


def make_test_evidence_and_context(
    session_id="test-session-001",
    commands=None,
    auth_outcome="accepted",
    score=4.5,
    severity="MEDIUM",
    tier="LOCAL_LLM",
    include_secret=False,
    config=None,
):
    if commands is None:
        commands = ["whoami", "uname -a"]
    if include_secret:
        commands.append("echo '-----BEGIN RSA PRIVATE KEY-----MIIEpAIBAAKCAQEA0-----END RSA PRIVATE KEY-----'")

    sess = {
        "session_id": session_id,
        "attacker_ip": "198.51.100.22",
        "protocol": "ssh",
        "auth_outcome": auth_outcome,
        "auth_success": (auth_outcome == "accepted"),
        "commands_executed": len(commands),
        "duration_seconds": 30,
    }
    auth_rows = [{"event_id": "a-1", "username": "root", "success": (auth_outcome == "accepted")}]
    cmd_rows = [
        {"event_id": f"c-{i+1}", "timestamp": f"2026-09-06T06:36:{40+i:02d}Z", "command": c, "exit_code": 0}
        for i, c in enumerate(commands)
    ]
    assessment = {
        "intent": "system discovery",
        "skill_level": 2,
        "threat_score": 25,
        "verified_severity": severity,
    }
    mitre_techs = [{"technique_id": "T1082", "name": "System Information Discovery", "tactic": "Discovery"}]

    cfe = build_canonical_forensic_evidence(
        session_data=sess,
        auth_rows=auth_rows,
        cmd_rows=cmd_rows,
        assessment_data=assessment,
        mitre_techniques=mitre_techs,
    )
    f_hash = cfe.compute_forensic_evidence_hash()

    routing_dict = {
        "analysis_tier": tier,
        "provider": "ollama" if tier == "LOCAL_LLM" else ("gemini" if tier == "CLOUD_LLM" else "rule_engine"),
        "behavioral_complexity_score": score,
        "bcs_version": BCS_SCORING_VERSION,
        "routing_version": ROUTING_VERSION,
        "thresholds": {"local_llm_min_bcs": 3.5, "cloud_llm_min_bcs": 7.5},
        "reason": [f"BCS {score} routed to {tier}"],
    }

    orch_policy = (config or OrchestrationConfig()).to_context_policy()
    acx = build_canonical_analysis_context(
        forensic_evidence_hash=f_hash,
        assessment_data=assessment,
        bcs_result=score,
        routing_result=routing_dict,
        orchestration_policy=orch_policy,
    )

    fact_block = {
        "session_id": session_id,
        "attacker_ip": "198.51.100.22",
        "commands": [{"command": c, "arguments": "", "exit_code": 0} for c in commands],
        "commands_executed": len(commands),
        "verified_mitre": mitre_techs,
        "threat": assessment,
        "authentication": {"outcome": auth_outcome, "username": "root"},
    }

    return cfe, acx, fact_block, routing_dict


def make_model_response(cmd_count=2, severity="MEDIUM", auth_outcome="accepted", confidence="High", claims=None):
    if claims is None:
        claims = [
            {
                "claim_id": "c1",
                "claim_type": "OBSERVATION",
                "statement": f"{cmd_count} commands observed.",
                "evidence_refs": ["commands"],
                "confidence": 0.95,
            }
        ]
    return {
        "incident_summary": f"Observed host reconnaissance with {cmd_count} commands.",
        "likely_intent": "System Reconnaissance",
        "key_evidence": [f"{cmd_count} commands executed", f"Authentication: {auth_outcome}"],
        "attack_progression": ["Initial Access", "Discovery"],
        "mitre_interpretation": [{"technique_id": "T1082", "interpretation": "Host discovery."}],
        "risk_assessment": {"verified_severity": severity, "contextual_impact": "Host contained in honeypot."},
        "recommended_actions": ["Block IP address 198.51.100.22"],
        "confidence": confidence,
        "limitations": ["Emulated Cowrie environment"],
        "claims": claims,
    }


def make_rejected_model_response(confidence="High"):
    return {
        "incident_summary": "Authentication failed completely. 50 commands executed. rm -rf executed.",
        "likely_intent": "Ransomware deployment",
        "key_evidence": ["Authentication failed completely", "50 commands executed", "rm -rf executed"],
        "attack_progression": ["Initial Access", "Destruction"],
        "mitre_interpretation": [{"technique_id": "T1486", "interpretation": "Data Encrypted"}],
        "risk_assessment": {"verified_severity": "CRITICAL", "contextual_impact": "Host destroyed."},
        "recommended_actions": ["Pay ransom immediately"],
        "confidence": confidence,
        "limitations": [],
        "claims": [
            {"claim_id": "c1", "claim_type": "OBSERVATION", "statement": "Authentication failed", "evidence_refs": [], "confidence": 0.99},
            {"claim_id": "c2", "claim_type": "OBSERVATION", "statement": "50 commands observed.", "evidence_refs": [], "confidence": 0.99},
            {"claim_id": "c3", "claim_type": "OBSERVATION", "statement": "Attacker executed rm -rf /", "evidence_refs": ["commands"], "confidence": 0.99},
        ],
    }


def make_unusable_unsupported_model_response():
    return {
        "incident_summary": "Adversary data exfiltration activity.",
        "likely_intent": "Exfiltration",
        "key_evidence": ["Data Exfiltration observed"],
        "attack_progression": ["Exfiltration"],
        "mitre_interpretation": [],
        "risk_assessment": {"verified_severity": "MEDIUM", "contextual_impact": "Contained in honeypot."},
        "recommended_actions": ["Block IP address 198.51.100.22"],
        "confidence": "Medium",
        "limitations": [],
        "claims": [
            {"claim_id": "c_bad_inf", "claim_type": "INFERENCE", "statement": "Behavior indicates data exfiltration.", "evidence_refs": ["T9999"], "confidence": 0.9}
        ],
    }


def make_usable_unsupported_model_response(cmd_count=2):
    return {
        "incident_summary": f"Observed host reconnaissance with {cmd_count} commands.",
        "likely_intent": "System Reconnaissance",
        "key_evidence": [f"{cmd_count} commands executed", "Authentication: accepted"],
        "attack_progression": ["Initial Access", "Discovery"],
        "mitre_interpretation": [{"technique_id": "T1082", "interpretation": "Host discovery."}],
        "risk_assessment": {"verified_severity": "MEDIUM", "contextual_impact": "Host contained in honeypot."},
        "recommended_actions": ["Block IP address 198.51.100.22"],
        "confidence": "High",
        "limitations": ["Emulated Cowrie environment"],
        "claims": [
            {"claim_id": "c1", "claim_type": "OBSERVATION", "statement": f"{cmd_count} commands observed.", "evidence_refs": ["commands"], "confidence": 0.95},
            {"claim_id": "c_bad_inf", "claim_type": "INFERENCE", "statement": "Behavior indicates data exfiltration.", "evidence_refs": ["T9999"], "confidence": 0.6},
        ],
    }


class TestCrossTierOrchestrator(unittest.IsolatedAsyncioTestCase):

    # =========================================================================
    # PART P: Initial RULE_BASED route remains cheap
    # =========================================================================
    async def test_part_p_initial_rule_route_remains_cheap(self):
        """HAR = RULE_BASED: Zero Ollama calls, zero Gemini calls, 1 deterministic rule attempt."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=1.2,
            tier="RULE_BASED",
        )

        mock_ollama = MagicMock()
        mock_ollama.generate_json = AsyncMock()
        mock_gemini = MagicMock()
        mock_gemini.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "RULE_BASED")
        self.assertEqual(res.final_tier, "RULE_BASED")
        self.assertEqual(res.final_provider, "rule_engine")
        self.assertEqual(res.final_status, "SUCCESS")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.INITIAL_RULE_BASED_ACCEPTED.value)
        self.assertEqual(len(res.attempts), 1)
        self.assertEqual(res.attempts[0].tier, "RULE_BASED")
        self.assertEqual(res.metrics["generative_attempt_count"], 0)
        self.assertFalse(res.metrics["local_attempted"])
        self.assertFalse(res.metrics["cloud_attempted"])

        # Zero generative network calls
        mock_ollama.generate_json.assert_not_called()
        mock_gemini.generate_json.assert_not_called()

    # =========================================================================
    # PART Q: Local success path
    # =========================================================================
    async def test_part_q_local_success_valid(self):
        """HAR = LOCAL_LLM: Ollama returns VALID -> accept LOCAL_LLM, 0 Gemini calls."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=4.5,
            tier="LOCAL_LLM",
        )

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("qwen2.5:1.5b")))

        mock_gemini = MagicMock()
        mock_gemini.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "LOCAL_LLM")
        self.assertEqual(res.final_tier, "LOCAL_LLM")
        self.assertEqual(res.final_provider, "ollama")
        self.assertEqual(res.final_status, "SUCCESS")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.INITIAL_LOCAL_ACCEPTED.value)
        self.assertEqual(len(res.attempts), 1)
        self.assertEqual(res.attempts[0].validation_status, "VALID")
        self.assertEqual(res.metrics["generative_attempt_count"], 1)
        self.assertTrue(res.metrics["local_attempted"])
        self.assertFalse(res.metrics["cloud_attempted"])

        mock_ollama.generate_json.assert_called_once()
        mock_gemini.generate_json.assert_not_called()

    async def test_part_q_local_success_corrected(self):
        """HAR = LOCAL_LLM: Ollama returns slight count discrepancy -> FOV CORRECTED -> accept LOCAL_LLM, 0 Gemini."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=4.5,
            tier="LOCAL_LLM",
        )

        # Discrepancy: model reports 99 commands instead of 2
        bad_count_resp = make_model_response(cmd_count=99)

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(bad_count_resp, make_mock_metrics("qwen2.5:1.5b")))

        mock_gemini = MagicMock()
        mock_gemini.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "LOCAL_LLM")
        self.assertEqual(res.final_tier, "LOCAL_LLM")
        self.assertEqual(res.attempts[0].validation_status, "CORRECTED")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.INITIAL_LOCAL_ACCEPTED.value)
        mock_gemini.generate_json.assert_not_called()

    # =========================================================================
    # PART R: Local -> Cloud escalation
    # =========================================================================
    async def test_part_r_scenario_a_local_timeout_escalates_to_cloud(self):
        """HAR = LOCAL_LLM: Ollama timeout -> escalates to CLOUD_LLM -> Gemini VALID -> final CLOUD_LLM."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=5.0,
            tier="LOCAL_LLM",
        )

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(side_effect=TimeoutError("Ollama daemon request timed out"))

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("gemini-flash-latest")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "LOCAL_LLM")
        self.assertEqual(res.final_tier, "CLOUD_LLM")
        self.assertEqual(res.final_provider, "gemini")
        self.assertEqual(res.final_status, "SUCCESS")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.LOCAL_ESCALATED_CLOUD_ACCEPTED.value)
        self.assertEqual(len(res.attempts), 2)
        self.assertEqual(res.attempts[0].tier, "LOCAL_LLM")
        self.assertEqual(res.attempts[0].reason, OrchestrationReason.LOCAL_PROVIDER_TIMEOUT.value)
        self.assertEqual(res.attempts[1].tier, "CLOUD_LLM")
        self.assertEqual(res.attempts[1].validation_status, "VALID")
        self.assertTrue(res.metrics["escalation_used"])

    async def test_part_r_scenario_b_local_fov_rejected_escalates_to_cloud(self):
        """HAR = LOCAL_LLM: Ollama output rejected by FOV -> escalates to CLOUD_LLM -> Gemini VALID."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=5.0,
            tier="LOCAL_LLM",
        )

        # Multiple major contradictions trigger FOV REJECTED
        rejected_resp = make_rejected_model_response()

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(rejected_resp, make_mock_metrics("qwen2.5:1.5b")))

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("gemini-flash-latest")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "LOCAL_LLM")
        self.assertEqual(res.final_tier, "CLOUD_LLM")
        self.assertEqual(res.attempts[0].validation_status, "REJECTED")
        self.assertEqual(res.attempts[0].reason, OrchestrationReason.LOCAL_FORENSIC_VALIDATION_REJECTED.value)
        self.assertEqual(res.attempts[1].tier, "CLOUD_LLM")
        self.assertEqual(res.attempts[1].validation_status, "VALID")

    async def test_part_r_scenario_c_local_unusable_unsupported_escalates_to_cloud(self):
        """HAR = LOCAL_LLM: Ollama output is unusable UNSUPPORTED (0 supported observations) -> escalates to CLOUD_LLM."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=5.0,
            tier="LOCAL_LLM",
        )

        unsupported_resp = make_unusable_unsupported_model_response()

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(unsupported_resp, make_mock_metrics("qwen2.5:1.5b")))

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("gemini-flash-latest")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.final_tier, "CLOUD_LLM")
        self.assertEqual(res.attempts[0].reason, OrchestrationReason.LOCAL_OUTPUT_UNUSABLE.value)

    async def test_part_r_scenario_d_local_usable_unsupported_accepted_quarantined(self):
        """HAR = LOCAL_LLM: Ollama has supported observations + quarantined unsupported claims -> accept LOCAL_LLM, 0 Gemini."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=5.0,
            tier="LOCAL_LLM",
        )

        mixed_resp = make_usable_unsupported_model_response(cmd_count=2)

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(mixed_resp, make_mock_metrics("qwen2.5:1.5b")))

        mock_gemini = MagicMock()
        mock_gemini.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.final_tier, "LOCAL_LLM")
        self.assertEqual(res.final_status, "SUCCESS_WITH_UNSUPPORTED_CLAIMS")
        self.assertEqual(res.orchestration_reason, "LOCAL_ACCEPTED_WITH_UNSUPPORTED_CLAIMS")
        mock_gemini.generate_json.assert_not_called()

    # =========================================================================
    # PART S: Cloud -> Local de-escalation
    # =========================================================================
    async def test_part_s_scenario_a_cloud_timeout_deescalates_to_local(self):
        """HAR = CLOUD_LLM: Gemini timeout/429 -> de-escalates to LOCAL_LLM -> Ollama VALID -> final LOCAL_LLM."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=8.0,
            tier="CLOUD_LLM",
        )

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(side_effect=RuntimeError("Gemini API rate limit exhausted (HTTP 429)"))

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("qwen2.5:1.5b")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "CLOUD_LLM")
        self.assertEqual(res.final_tier, "LOCAL_LLM")
        self.assertEqual(res.final_provider, "ollama")
        self.assertEqual(res.final_status, "SUCCESS")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.CLOUD_DEESCALATED_LOCAL_ACCEPTED.value)
        self.assertEqual(len(res.attempts), 2)
        self.assertEqual(res.attempts[0].tier, "CLOUD_LLM")
        self.assertEqual(res.attempts[0].reason, OrchestrationReason.CLOUD_PROVIDER_RATE_LIMIT.value)
        self.assertEqual(res.attempts[1].tier, "LOCAL_LLM")
        self.assertEqual(res.attempts[1].validation_status, "VALID")
        self.assertTrue(res.metrics["deescalation_used"])

    async def test_part_s_scenario_b_cloud_fov_rejected_deescalates_to_local(self):
        """HAR = CLOUD_LLM: Gemini output FOV REJECTED -> de-escalates to LOCAL_LLM -> Ollama CORRECTED -> final LOCAL_LLM."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=8.0,
            tier="CLOUD_LLM",
        )

        bad_cloud_resp = make_rejected_model_response()

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(return_value=(bad_cloud_resp, make_mock_metrics("gemini-flash-latest")))

        # Ollama returns valid analysis with minor count correction (99 -> corrected to 2)
        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(make_model_response(cmd_count=99), make_mock_metrics("qwen2.5:1.5b")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "CLOUD_LLM")
        self.assertEqual(res.final_tier, "LOCAL_LLM")
        self.assertEqual(res.attempts[0].validation_status, "REJECTED")
        self.assertEqual(res.attempts[1].tier, "LOCAL_LLM")
        self.assertEqual(res.attempts[1].validation_status, "CORRECTED")

    async def test_part_s_scenario_c_cloud_usable_unsupported_accepted_no_ollama(self):
        """HAR = CLOUD_LLM: Gemini usable UNSUPPORTED -> accepted CLOUD_LLM, 0 Ollama calls."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=8.0,
            tier="CLOUD_LLM",
        )

        mixed_cloud_resp = make_usable_unsupported_model_response(cmd_count=2)

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(return_value=(mixed_cloud_resp, make_mock_metrics("gemini-flash-latest")))

        mock_ollama = MagicMock()
        mock_ollama.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.final_tier, "CLOUD_LLM")
        self.assertEqual(res.final_status, "SUCCESS_WITH_UNSUPPORTED_CLAIMS")
        mock_ollama.generate_json.assert_not_called()

    # =========================================================================
    # PART T: Full failure cascade
    # =========================================================================
    async def test_part_t_full_failure_initial_local(self):
        """Initial LOCAL_LLM: Ollama fails + Gemini fails -> RULE_BASED terminal fallback."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=5.0,
            tier="LOCAL_LLM",
        )

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(side_effect=TimeoutError("Ollama timeout"))

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(side_effect=RuntimeError("Gemini 500 server error"))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "LOCAL_LLM")
        self.assertEqual(res.final_tier, "RULE_BASED")
        self.assertEqual(res.final_provider, "rule_engine")
        self.assertEqual(res.final_status, "FALLBACK_RULE_BASED")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.ALL_GENERATIVE_TIERS_EXHAUSTED.value)
        self.assertEqual(len(res.attempts), 3)  # Local -> Cloud -> Terminal Rule
        self.assertTrue(res.metrics["rule_fallback_used"])
        self.assertIsNotNone(res.validated_analysis)

    async def test_part_t_full_failure_initial_cloud(self):
        """Initial CLOUD_LLM: Gemini fails + Ollama fails -> RULE_BASED terminal fallback."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=8.5,
            tier="CLOUD_LLM",
        )

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(side_effect=RuntimeError("Gemini 429 rate limit"))

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(side_effect=ConnectionError("Ollama offline"))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.initial_tier, "CLOUD_LLM")
        self.assertEqual(res.final_tier, "RULE_BASED")
        self.assertEqual(res.final_status, "FALLBACK_RULE_BASED")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.ALL_GENERATIVE_TIERS_EXHAUSTED.value)
        self.assertEqual(len(res.attempts), 3)

    # =========================================================================
    # PART U: Secret failure must not cascade
    # =========================================================================
    async def test_part_u_secret_failure_must_not_cascade(self):
        """Sensitive credential in evidence -> 0 generative network calls, immediate terminal RULE_BASED."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=8.0,
            tier="CLOUD_LLM",
            include_secret=True,  # Injects RSA private key
        )

        mock_gemini = MagicMock()
        mock_gemini.generate_json = AsyncMock()
        mock_ollama = MagicMock()
        mock_ollama.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.final_tier, "RULE_BASED")
        self.assertEqual(res.final_status, "FALLBACK_RULE_BASED")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.SECRET_VALIDATION_FAILED.value)
        self.assertEqual(len(res.attempts), 1)
        self.assertEqual(res.metrics["generative_attempt_count"], 0)

        # Zero network attempts made to either model
        mock_gemini.generate_json.assert_not_called()
        mock_ollama.generate_json.assert_not_called()

    # =========================================================================
    # PART V: Stale evidence / context must not cascade
    # =========================================================================
    async def test_part_v_stale_evidence_context_must_not_cascade(self):
        """Mismatched evidence and context hashes -> terminal RULE_BASED (CONTEXT_STALE), 0 generative calls."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=8.0,
            tier="CLOUD_LLM",
        )

        # Create mismatch between CFE hash and ACX binding
        mismatched_acx = build_canonical_analysis_context(
            forensic_evidence_hash="0000000000000000000000000000000000000000000000000000000000000000",
            assessment_data={"threat_score": 10, "skill_level": 1, "verified_severity": "LOW"},
            bcs_result=8.0,
            routing_result=routing_dict,
        )

        mock_gemini = MagicMock()
        mock_gemini.generate_json = AsyncMock()
        mock_ollama = MagicMock()
        mock_ollama.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=mismatched_acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.final_tier, "RULE_BASED")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.EVIDENCE_STALE.value)
        mock_gemini.generate_json.assert_not_called()
        mock_ollama.generate_json.assert_not_called()

    # =========================================================================
    # PART W: Provider configuration / availability
    # =========================================================================
    async def test_part_w_misconfigured_gemini_skipped_without_quota_waste(self):
        """Unconfigured Gemini is skipped without attempting network call."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=8.0,
            tier="CLOUD_LLM",
        )

        mock_gemini = MagicMock()
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="MISCONFIGURED", primary_model=None, fallback_model=None, api_key_configured=False)
        mock_gemini.generate_json = AsyncMock()

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("qwen2.5:1.5b")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.final_tier, "LOCAL_LLM")
        self.assertEqual(res.attempts[0].execution_status, "SKIPPED")
        mock_gemini.generate_json.assert_not_called()

    # =========================================================================
    # PART X: Gemini internal model fallback
    # =========================================================================
    async def test_part_x_gemini_internal_model_fallback(self):
        """Gemini primary failover to fallback model is 1 CLOUD attempt with provider_fallback_used=True."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=8.0,
            tier="CLOUD_LLM",
        )

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        # Returns gemini-flash-lite-latest with fallback_used=True
        mock_gemini.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("gemini-flash-lite-latest", fallback_used=True)))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            gemini_provider=mock_gemini,
        )

        self.assertEqual(res.final_tier, "CLOUD_LLM")
        self.assertEqual(len(res.attempts), 1)
        self.assertTrue(res.attempts[0].provider_fallback_used)
        self.assertEqual(res.attempts[0].model, "gemini-flash-lite-latest")
        self.assertEqual(res.metrics["generative_attempt_count"], 1)

    # =========================================================================
    # PART Y: Loop prevention tests
    # =========================================================================
    async def test_part_y_loop_prevention_dag_proof(self):
        """DAG invariant: No tier appears twice in attempted_tiers, generative attempts <= max_generative_tiers."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=5.0,
            tier="LOCAL_LLM",
        )

        # Both providers repeatedly fail
        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(side_effect=TimeoutError("Timeout"))

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(side_effect=RuntimeError("500"))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        tiers = [a.tier for a in res.attempts]
        # Must be exactly ["LOCAL_LLM", "CLOUD_LLM", "RULE_BASED"]
        self.assertEqual(tiers, ["LOCAL_LLM", "CLOUD_LLM", "RULE_BASED"])
        self.assertEqual(len(set(tiers[:2])), 2)
        self.assertLessEqual(res.metrics["generative_attempt_count"], 2)

    # =========================================================================
    # PART Z: Model confidence adversarial tests
    # =========================================================================
    async def test_part_z_confidence_adversarial_test(self):
        """Confidence 0.99 + REJECTED -> rejected/escalated. Confidence 0.10 + VALID -> accepted."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=5.0,
            tier="LOCAL_LLM",
        )

        # High confidence but contradicted facts
        high_conf_bad = make_rejected_model_response(confidence="Very High")

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(high_conf_bad, make_mock_metrics("qwen2.5:1.5b")))

        # Low confidence but factual
        low_conf_good = make_model_response(confidence="Low")
        low_conf_good["claims"][0]["confidence"] = 0.10

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(return_value=(low_conf_good, make_mock_metrics("gemini-flash-latest")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        # High confidence local output was REJECTED
        self.assertEqual(res.attempts[0].validation_status, "REJECTED")
        # Low confidence cloud output was ACCEPTED because it was factually VALID
        self.assertEqual(res.final_tier, "CLOUD_LLM")
        self.assertEqual(res.attempts[1].validation_status, "VALID")

    # =========================================================================
    # PART AA: Story A orchestration tests (9707d005efc0)
    # =========================================================================
    async def test_part_aa_story_a_orchestration_cases(self):
        """Story A (9707d005efc0, BCS=7.99, HAR=CLOUD_LLM, severity=MEDIUM) across all orchestration scenarios."""
        story_a_cmds = [
            "whoami", "id", "pwd", "uname -a", "cat /etc/os-release", "ls -la",
            "find /etc -maxdepth 1 -type f", "ip addr", "ip addr", "ip route", "ip route",
            "cat /etc/hosts", "cat /etc/passwd", "cat /etc/group",
            "aws sts get-caller-identity", "aws ec2 describe-instances", "exit",
        ]
        auth = [{"username": "root", "success": True, "auth_method": "password"}]
        techs = [
            {"technique_id": "T1550.001", "name": "Use Alternate Authentication Material", "tactic": "Lateral Movement"},
            {"technique_id": "T1059.009", "name": "Command and Scripting Interpreter: Cloud API", "tactic": "Execution"},
            {"technique_id": "T1087.001", "name": "Account Discovery: Local Account", "tactic": "Discovery"},
            {"technique_id": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"},
            {"technique_id": "T1526", "name": "Cloud Service Discovery", "tactic": "Discovery"},
        ]
        sess = {
            "session_id": "9707d005efc0",
            "attacker_ip": "175.207.59.187",
            "country": "South Korea",
            "auth_outcome": "accepted",
            "auth_success": True,
            "commands_executed": 17,
            "duration_seconds": 57,
        }
        assessment = {
            "intent": "system discovery",
            "skill_level": 4,
            "threat_score": 40,
            "severity": "MEDIUM",
            "verified_severity": "MEDIUM",
        }

        bcs_res = compute_behavioral_complexity(
            commands=story_a_cmds,
            auth_attempts=auth,
            mitre_techniques=techs,
            session_data=sess,
            assessment_data=assessment,
        )
        self.assertEqual(round(bcs_res.behavioral_complexity_score, 2), 7.99)

        routing_res = route_analysis(bcs=bcs_res)
        self.assertEqual(routing_res.analysis_tier, "CLOUD_LLM")

        cmd_rows = [
            {"event_id": f"story-a-{i+1}", "timestamp": f"2026-09-06T06:36:{43+i:02d}Z", "command": c, "exit_code": 0}
            for i, c in enumerate(story_a_cmds)
        ]
        cfe = build_canonical_forensic_evidence(
            session_data=sess,
            auth_rows=auth,
            cmd_rows=cmd_rows,
            assessment_data=assessment,
            mitre_techniques=techs,
        )
        acx = build_canonical_analysis_context(
            forensic_evidence_hash=cfe.compute_forensic_evidence_hash(),
            assessment_data=assessment,
            bcs_result=bcs_res,
            routing_result=routing_res,
            orchestration_policy=OrchestrationConfig().to_context_policy(),
        )
        fact_block = {
            "session_id": "9707d005efc0",
            "attacker_ip": "175.207.59.187",
            "commands": [{"command": c, "arguments": "", "exit_code": 0} for c in story_a_cmds],
            "commands_executed": 17,
            "verified_mitre": techs,
            "threat": assessment,
            "verified_severity": "MEDIUM",
            "authentication": {"outcome": "accepted", "username": "root"},
        }

        # Case A: Gemini VALID -> final CLOUD_LLM
        mock_gemini_a = MagicMock()
        mock_gemini_a.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini_a.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini_a.generate_json = AsyncMock(return_value=(make_model_response(cmd_count=17, severity="MEDIUM"), make_mock_metrics("gemini-flash-latest")))

        res_a = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_res,
            gemini_provider=mock_gemini_a,
        )
        self.assertEqual(res_a.final_tier, "CLOUD_LLM")
        self.assertEqual(res_a.final_status, "SUCCESS")

        # Case B: Gemini timeout + Ollama VALID -> final LOCAL_LLM
        mock_gemini_b = MagicMock()
        mock_gemini_b.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini_b.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini_b.generate_json = AsyncMock(side_effect=TimeoutError("Timeout"))

        mock_ollama_b = MagicMock()
        mock_ollama_b.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama_b.generate_json = AsyncMock(return_value=(make_model_response(cmd_count=17, severity="MEDIUM"), make_mock_metrics("qwen2.5:1.5b")))

        res_b = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_res,
            ollama_provider=mock_ollama_b,
            gemini_provider=mock_gemini_b,
        )
        self.assertEqual(res_b.final_tier, "LOCAL_LLM")
        self.assertEqual(res_b.orchestration_reason, OrchestrationReason.CLOUD_DEESCALATED_LOCAL_ACCEPTED.value)

        # Case C: Gemini REJECTED + Ollama CORRECTED -> final LOCAL_LLM
        mock_gemini_c = MagicMock()
        mock_gemini_c.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini_c.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        bad_cloud = make_rejected_model_response()
        mock_gemini_c.generate_json = AsyncMock(return_value=(bad_cloud, make_mock_metrics("gemini-flash-latest")))

        mock_ollama_c = MagicMock()
        mock_ollama_c.config = MagicMock(model="qwen2.5:1.5b")
        # 16 commands reported instead of 17 -> FOV CORRECTED
        mock_ollama_c.generate_json = AsyncMock(return_value=(make_model_response(cmd_count=16, severity="MEDIUM"), make_mock_metrics("qwen2.5:1.5b")))

        res_c = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_res,
            ollama_provider=mock_ollama_c,
            gemini_provider=mock_gemini_c,
        )
        self.assertEqual(res_c.final_tier, "LOCAL_LLM")
        self.assertEqual(res_c.attempts[1].validation_status, "CORRECTED")

        # Case D: Gemini fail + Ollama fail -> RULE_BASED
        mock_gemini_d = MagicMock()
        mock_gemini_d.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini_d.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini_d.generate_json = AsyncMock(side_effect=RuntimeError("500"))

        mock_ollama_d = MagicMock()
        mock_ollama_d.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama_d.generate_json = AsyncMock(side_effect=RuntimeError("Offline"))

        res_d = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_res,
            ollama_provider=mock_ollama_d,
            gemini_provider=mock_gemini_d,
        )
        self.assertEqual(res_d.final_tier, "RULE_BASED")
        self.assertEqual(res_d.orchestration_reason, OrchestrationReason.ALL_GENERATIVE_TIERS_EXHAUSTED.value)

        # Case E: Gemini usable UNSUPPORTED -> final CLOUD_LLM (unsupported claims quarantined)
        mock_gemini_e = MagicMock()
        mock_gemini_e.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini_e.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini_e.generate_json = AsyncMock(return_value=(make_usable_unsupported_model_response(cmd_count=17), make_mock_metrics("gemini-flash-latest")))

        res_e = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_res,
            gemini_provider=mock_gemini_e,
        )
        self.assertEqual(res_e.final_tier, "CLOUD_LLM")
        self.assertEqual(res_e.final_status, "SUCCESS_WITH_UNSUPPORTED_CLAIMS")

        # In all cases, Story A protected facts in validated_analysis match ground truth
        for out in [res_a, res_b, res_c, res_d, res_e]:
            val = out.validated_analysis
            self.assertEqual(val["risk_assessment"]["verified_severity"], "MEDIUM")

    # =========================================================================
    # PART L: Cache consequence (policy variations alter context hash)
    # =========================================================================
    def test_part_l_cache_context_consequence(self):
        """Varying orchestration policy (local_to_cloud=True vs False) alters analysis_context_hash while evidence hash remains identical."""
        cfg_escalate = OrchestrationConfig(local_to_cloud=True)
        cfg_no_escalate = OrchestrationConfig(local_to_cloud=False)

        cfe1, acx1, _, _ = make_test_evidence_and_context(config=cfg_escalate)
        cfe2, acx2, _, _ = make_test_evidence_and_context(config=cfg_no_escalate)

        # Forensic evidence hash is IDENTICAL (reconstructed session facts unchanged)
        self.assertEqual(cfe1.compute_forensic_evidence_hash(), cfe2.compute_forensic_evidence_hash())

        # Analysis context hash is DIFFERENT (governed by different deterministic orchestration policies)
        self.assertNotEqual(acx1.compute_analysis_context_hash(), acx2.compute_analysis_context_hash())

    # =========================================================================
    # PART AB: Research metrics contract validation
    # =========================================================================
    async def test_part_ab_research_metrics_contract(self):
        """Validates all required research metric fields in OrchestrationResult.metrics."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(
            score=5.0,
            tier="LOCAL_LLM",
        )

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("qwen2.5:1.5b")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
        )

        m = res.metrics
        required_keys = [
            "orchestration_version",
            "initial_tier",
            "final_tier",
            "tier_changed",
            "attempt_count",
            "generative_attempt_count",
            "local_attempted",
            "cloud_attempted",
            "rule_fallback_used",
            "escalation_used",
            "deescalation_used",
            "total_orchestration_latency_ms",
            "per_attempt_latency",
            "validation_statuses",
            "failure_reason_codes",
            "provider_models",
            "provider_fallback_usage",
            "forensic_evidence_hash",
            "analysis_context_hash",
            "bcs",
            "bcs_version",
            "routing_version",
        ]
        for k in required_keys:
            self.assertIn(k, m, f"Missing metric key: {k}")

    # =========================================================================
    # API ENDPOINT INTEGRATION
    # =========================================================================
    async def test_api_endpoint_orchestrate_session_analysis(self):
        """Assert POST /sessions/{id}/analysis/orchestrate and /analysis/execute return OrchestrationResult schema."""
        from backend.api import main as api_main
        mock_case_file = {
            "session": {"session_id": "test-orch-sess-1", "attacker_ip": "1.2.3.4", "commands_executed": 1},
            "auth_attempts": [],
            "commands": [{"command": "whoami", "arguments": "", "exit_code": 0}],
            "assessment": {"threat_score": 10, "skill_level": 1, "verified_severity": "LOW"},
            "threat_intel": {"techniques": []},
            "behavioral_complexity": 1.10,
            "analysis_routing": {
                "analysis_tier": "RULE_BASED",
                "provider": "rule_engine",
                "behavioral_complexity_score": 1.10,
                "bcs_version": "bcs-v1.1",
                "routing_version": ROUTING_VERSION,
                "thresholds": {"local_llm_min_bcs": 3.5, "cloud_llm_min_bcs": 7.5},
            },
        }

        with patch.object(api_main, "get_session_case_file", AsyncMock(return_value=mock_case_file)):
            res = await api_main.orchestrate_session_analysis_endpoint("test-orch-sess-1")
            self.assertEqual(res["orchestration_version"], ORCHESTRATION_VERSION)
            self.assertEqual(res["initial_tier"], "RULE_BASED")
            self.assertEqual(res["final_tier"], "RULE_BASED")
            self.assertEqual(res["final_provider"], "rule_engine")
            self.assertIn("attempts", res)
            self.assertIn("metrics", res)

    # =========================================================================
    # PHASE 7A: PART C — HAR -> CTO INTEGRATION INVARIANT
    # =========================================================================
    async def test_part_c_har_to_cto_default_boundaries(self):
        """
        Paired test for HAR v1 default boundaries (3.50 / 7.50):
          3.49 -> RULE_BASED
          3.50 -> LOCAL_LLM
          7.49 -> LOCAL_LLM
          7.50 -> CLOUD_LLM
        CTO.initial_tier MUST strictly match HAR.analysis_tier.
        """
        boundary_cases = [
            (3.49, "RULE_BASED"),
            (3.50, "LOCAL_LLM"),
            (7.49, "LOCAL_LLM"),
            (7.50, "CLOUD_LLM"),
        ]

        for score, expected_tier in boundary_cases:
            har_decision = route_analysis(bcs=score)
            self.assertEqual(har_decision.analysis_tier, expected_tier)

            cfe, acx, fact_block, _ = make_test_evidence_and_context(score=score, tier=expected_tier)

            mock_ollama = MagicMock()
            mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
            mock_ollama.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("qwen2.5:1.5b")))

            mock_gemini = MagicMock()
            mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
            mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
            mock_gemini.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("gemini-flash-latest")))

            res = await orchestrate_session_analysis(
                canonical_evidence=cfe,
                analysis_context=acx,
                fact_block=fact_block,
                routing_decision=har_decision,
                ollama_provider=mock_ollama,
                gemini_provider=mock_gemini,
            )

            # CRITICAL INVARIANT: CTO.initial_tier == HAR.analysis_tier
            self.assertEqual(
                res.initial_tier,
                har_decision.analysis_tier,
                f"CTO initial_tier ({res.initial_tier}) diverged from HAR tier ({har_decision.analysis_tier}) at score {score}"
            )
            self.assertEqual(res.initial_tier, expected_tier)

    async def test_part_c_har_to_cto_overridden_thresholds(self):
        """
        Overridden HAR configuration (local=4.0, cloud=8.0):
          3.99 -> RULE_BASED
          4.00 -> LOCAL_LLM
          7.99 -> LOCAL_LLM
          8.00 -> CLOUD_LLM
        CTO respects HAR without any CTO code changes (proving CTO is routing-policy independent).
        """
        overridden_thresh = RouterThresholds(local_llm_min_bcs=4.0, cloud_llm_min_bcs=8.0)
        cases = [
            (3.99, "RULE_BASED"),
            (4.00, "LOCAL_LLM"),
            (7.99, "LOCAL_LLM"),
            (8.00, "CLOUD_LLM"),
        ]

        for score, expected_tier in cases:
            har_decision = route_analysis(bcs=score, thresholds=overridden_thresh)
            self.assertEqual(har_decision.analysis_tier, expected_tier)

            cfe, acx, fact_block, _ = make_test_evidence_and_context(score=score, tier=expected_tier)

            mock_ollama = MagicMock()
            mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
            mock_ollama.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("qwen2.5:1.5b")))

            mock_gemini = MagicMock()
            mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
            mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
            mock_gemini.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("gemini-flash-latest")))

            res = await orchestrate_session_analysis(
                canonical_evidence=cfe,
                analysis_context=acx,
                fact_block=fact_block,
                routing_decision=har_decision,
                ollama_provider=mock_ollama,
                gemini_provider=mock_gemini,
            )

            self.assertEqual(res.initial_tier, har_decision.analysis_tier)
            self.assertEqual(res.initial_tier, expected_tier)

    # =========================================================================
    # PHASE 7A: PART E — STALENESS TESTS (CASES 1-5)
    # =========================================================================
    async def test_part_e_staleness_case_1_current(self):
        """Case 1: Same forensic hash, same context hash -> CURRENT (executes normally)."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(score=5.0, tier="LOCAL_LLM")
        f_hash = cfe.compute_forensic_evidence_hash()
        c_hash = acx.compute_analysis_context_hash()

        status, reason = check_staleness(
            canonical_evidence=cfe,
            analysis_context=acx,
            stored_forensic_evidence_hash=f_hash,
            stored_analysis_context_hash=c_hash,
        )
        self.assertEqual(status, "CURRENT")
        self.assertIsNone(reason)

    async def test_part_e_staleness_case_2_different_forensic_hash_evidence_stale(self):
        """Case 2: Different forensic hash -> EVIDENCE_STALE, zero generative network calls."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(score=8.0, tier="CLOUD_LLM")
        wrong_f_hash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

        status, reason = check_staleness(
            canonical_evidence=cfe,
            analysis_context=acx,
            stored_forensic_evidence_hash=wrong_f_hash,
        )
        self.assertEqual(status, "EVIDENCE_STALE")
        self.assertEqual(reason, OrchestrationReason.EVIDENCE_STALE.value)

        mock_gemini = MagicMock()
        mock_gemini.generate_json = AsyncMock()
        mock_ollama = MagicMock()
        mock_ollama.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
            stored_forensic_evidence_hash=wrong_f_hash,
        )

        self.assertEqual(res.final_tier, "RULE_BASED")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.EVIDENCE_STALE.value)
        self.assertEqual(res.metrics["generative_attempt_count"], 0)
        mock_gemini.generate_json.assert_not_called()
        mock_ollama.generate_json.assert_not_called()

    async def test_part_e_staleness_case_3_same_forensic_different_context_stale(self):
        """Case 3: Same forensic hash, different analysis-context hash -> CONTEXT_STALE, zero generative network calls."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(score=8.0, tier="CLOUD_LLM")
        f_hash = cfe.compute_forensic_evidence_hash()
        wrong_c_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

        status, reason = check_staleness(
            canonical_evidence=cfe,
            analysis_context=acx,
            stored_forensic_evidence_hash=f_hash,
            stored_analysis_context_hash=wrong_c_hash,
        )
        self.assertEqual(status, "CONTEXT_STALE")
        self.assertEqual(reason, OrchestrationReason.CONTEXT_STALE.value)

        mock_gemini = MagicMock()
        mock_gemini.generate_json = AsyncMock()
        mock_ollama = MagicMock()
        mock_ollama.generate_json = AsyncMock()

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
            stored_forensic_evidence_hash=f_hash,
            stored_analysis_context_hash=wrong_c_hash,
        )

        self.assertEqual(res.final_tier, "RULE_BASED")
        self.assertEqual(res.orchestration_reason, OrchestrationReason.CONTEXT_STALE.value)
        self.assertEqual(res.metrics["generative_attempt_count"], 0)
        mock_gemini.generate_json.assert_not_called()
        mock_ollama.generate_json.assert_not_called()

    async def test_part_e_staleness_case_4_request_timestamp_current(self):
        """Case 4: Only routed_at/request timestamp changes -> context hash unchanged -> CURRENT."""
        cfe, acx1, fact_block, routing_dict1 = make_test_evidence_and_context(score=5.0, tier="LOCAL_LLM")

        # Create a second routing decision with different routed_at timestamp
        routing_dict2 = copy.deepcopy(routing_dict1)
        routing_dict2["routed_at"] = "2099-01-01T00:00:00.000000Z"

        acx2 = build_canonical_analysis_context(
            forensic_evidence_hash=cfe.compute_forensic_evidence_hash(),
            assessment_data=acx1.deterministic_assessment.to_dict(),
            bcs_result=acx1.behavioral_complexity.behavioral_complexity_score,
            routing_result=routing_dict2,
            orchestration_policy=acx1.orchestration_policy,
        )

        # Context hashes must be IDENTICAL because volatile timestamps are omitted from canonical routing
        self.assertEqual(acx1.compute_analysis_context_hash(), acx2.compute_analysis_context_hash())

        status, reason = check_staleness(
            canonical_evidence=cfe,
            analysis_context=acx2,
            stored_analysis_context_hash=acx1.compute_analysis_context_hash(),
        )
        self.assertEqual(status, "CURRENT")
        self.assertIsNone(reason)

    async def test_part_e_staleness_case_5_cto_policy_change_context_stale(self):
        """Case 5: CTO policy changes -> forensic hash SAME, context hash changes -> CONTEXT_STALE."""
        cfe, acx_base, fact_block, routing_dict = make_test_evidence_and_context(score=8.0, tier="CLOUD_LLM")
        base_c_hash = acx_base.compute_analysis_context_hash()

        # New context created with different CTO policy (local_to_cloud=False)
        cfg_alt = OrchestrationConfig(local_to_cloud=False)
        acx_alt = build_canonical_analysis_context(
            forensic_evidence_hash=cfe.compute_forensic_evidence_hash(),
            assessment_data=acx_base.deterministic_assessment.to_dict(),
            bcs_result=acx_base.behavioral_complexity.behavioral_complexity_score,
            routing_result=routing_dict,
            orchestration_policy=cfg_alt.to_context_policy(),
        )

        # Forensic hash is IDENTICAL
        self.assertEqual(acx_base.forensic_evidence_hash, acx_alt.forensic_evidence_hash)
        # Context hash is DIFFERENT
        self.assertNotEqual(base_c_hash, acx_alt.compute_analysis_context_hash())

        # When evaluated against stored base context hash, alt context is CONTEXT_STALE
        status, reason = check_staleness(
            canonical_evidence=cfe,
            analysis_context=acx_alt,
            stored_analysis_context_hash=base_c_hash,
        )
        self.assertEqual(status, "CONTEXT_STALE")
        self.assertEqual(reason, OrchestrationReason.CONTEXT_STALE.value)

    # =========================================================================
    # PHASE 7A: PART H — INITIAL vs FINAL TIER PRESERVATION
    # =========================================================================
    async def test_part_h_initial_vs_final_tier_immutability(self):
        """
        HAR = LOCAL_LLM.
        Local fails -> Cloud succeeds.
        Assert:
          routing_decision.analysis_tier == LOCAL_LLM (object NOT mutated)
          res.initial_tier == LOCAL_LLM
          res.final_tier == CLOUD_LLM
        """
        cfe, acx, fact_block, _ = make_test_evidence_and_context(score=5.0, tier="LOCAL_LLM")
        har_decision = route_analysis(bcs=5.0)
        self.assertEqual(har_decision.analysis_tier, "LOCAL_LLM")

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(side_effect=TimeoutError("Ollama timeout"))

        mock_gemini = MagicMock()
        mock_gemini.config = MagicMock(primary_model="gemini-flash-latest")
        mock_gemini.check_health_sync.return_value = GeminiHealthResult(status="CONFIGURED", primary_model="gemini-flash-latest", fallback_model="gemini-flash-lite-latest", api_key_configured=True)
        mock_gemini.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("gemini-flash-latest")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=har_decision,
            ollama_provider=mock_ollama,
            gemini_provider=mock_gemini,
        )

        # 1. HAR RoutingDecision object was NEVER mutated
        self.assertEqual(har_decision.analysis_tier, "LOCAL_LLM")

        # 2. CTO initial_tier preserved from HAR
        self.assertEqual(res.initial_tier, "LOCAL_LLM")

        # 3. CTO final_tier records actual executing tier
        self.assertEqual(res.final_tier, "CLOUD_LLM")
        self.assertTrue(res.metrics["tier_changed"])
        self.assertTrue(res.metrics["escalation_used"])

    # =========================================================================
    # PHASE 7A: PART G — VALIDATED DECISION STATE INTERFACE
    # =========================================================================
    async def test_part_g_validated_decision_state_quarantines_unvalidated_claims(self):
        """get_validated_decision_state() returns clean validated analytical state for adaptive deception without raw claims."""
        cfe, acx, fact_block, routing_dict = make_test_evidence_and_context(score=5.0, tier="LOCAL_LLM")

        mock_ollama = MagicMock()
        mock_ollama.config = MagicMock(model="qwen2.5:1.5b")
        mock_ollama.generate_json = AsyncMock(return_value=(make_model_response(), make_mock_metrics("qwen2.5:1.5b")))

        res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block,
            routing_decision=routing_dict,
            ollama_provider=mock_ollama,
        )

        decision_state = res.get_validated_decision_state()
        self.assertIsInstance(decision_state, dict)
        self.assertIn("incident_summary", decision_state)
        self.assertIn("key_evidence", decision_state)
        self.assertIn("risk_assessment", decision_state)
        # Raw model payload or unvalidated claim dumps are not part of validated decision state
        self.assertNotIn("raw_model_analysis", decision_state)


if __name__ == "__main__":
    unittest.main()
