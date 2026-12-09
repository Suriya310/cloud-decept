"""
Test Suite for Deterministic Adaptive Deception Feedback Engine (DDE v1)
Phase 8 — CloudDecept Patent Research Module

Tests:
Part W: Input Isolation (raw LLM text, quarantined claims ignored).
Part X: Deterministic Strategy Selection (basic recon, account discovery, credential probing, cloud discovery, stale/rejected).
Part Y: Safety & Allowlist Controls (unknown capability blocked, only registry adapters execute).
Part Z: Idempotency (identical fingerprint -> ALREADY_APPLIED).
Part AA: Stale Decision Prevention (evidence hash mismatch -> EVIDENCE_STALE; context mismatch -> CONTEXT_STALE).
Part AB: Dry-Run Mode (environment_changed == False).
Part AC: Story A (9707d005efc0) Deterministic Selection (DECOY_CLOUD_RESOURCE in dry run).
Part AD: Closed-Loop Synthetic Experiment (Cycle 0 -> Action -> Attacker Reaction -> Cycle 1 new hash -> Stale check).
API Endpoints: POST /sessions/{id}/deception/decide and /apply.
"""

from __future__ import annotations

import copy
import hashlib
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

from backend.api.analysis_router import RoutingDecision, route_analysis, ROUTING_VERSION
from backend.api.behavior_complexity import compute_behavioral_complexity, classify_complexity_level
from backend.api.evidence_integrity import (
    CanonicalForensicEvidence,
    CanonicalAnalysisContext,
    build_canonical_forensic_evidence,
    build_canonical_analysis_context,
)
from backend.api.cross_tier_orchestrator import (
    OrchestrationResult,
    OrchestrationReason,
    OrchestrationConfig,
    TierAttempt,
)
from backend.api.forensic_output_validator import ValidationStatus
from backend.api.deception_controller import (
    DECEPTION_POLICY_VERSION,
    DECEPTION_CAPABILITY_REGISTRY,
    CapabilityStatus,
    DecisionStatus,
    ApplicationStatus,
    DeceptionCapability,
    ValidatedDecisionState,
    DeceptionDecision,
    DeceptionApplicationResult,
    extract_validated_decision_state,
    decide_deception_action,
    apply_deception_action,
    reset_deception_store,
)


def make_test_evidence(
    session_id="test-decept-sess",
    commands=None,
    techniques=None,
    auth_outcome="accepted",
):
    if commands is None:
        commands = ["whoami", "pwd"]
    if techniques is None:
        techniques = []

    sess = {
        "session_id": session_id,
        "start_time": "2026-09-06T06:36:43Z",
        "end_time": "2026-09-06T06:37:40Z",
        "duration_seconds": 57,
        "attacker_ip": "198.51.100.22",
        "country": "Netherlands",
    }
    cmd_rows = [
        {"event_id": f"cmd-{i+1}", "timestamp": f"2026-09-06T06:36:{44+i:02d}Z", "command": c, "exit_code": 0}
        for i, c in enumerate(commands)
    ]
    auth_rows = [{"username": "root", "success": (auth_outcome == "accepted"), "auth_method": "password"}]
    mitre_list = [
        {"technique_id": t, "name": f"Technique {t}", "tactic": "Discovery"} if isinstance(t, str) else t
        for t in techniques
    ]

    cfe = build_canonical_forensic_evidence(
        session_data=sess,
        auth_rows=auth_rows,
        cmd_rows=cmd_rows,
        assessment_data={"threat_score": 30, "skill_level": 2, "verified_severity": "MEDIUM"},
        mitre_techniques=mitre_list,
    )
    bcs_res = compute_behavioral_complexity(
        commands=commands,
        auth_attempts=auth_rows,
        mitre_techniques=mitre_list,
        session_data=sess,
    )
    routing = route_analysis(bcs=bcs_res)
    acx = build_canonical_analysis_context(
        forensic_evidence_hash=cfe.compute_forensic_evidence_hash(),
        assessment_data={"threat_score": 30, "skill_level": 2, "verified_severity": "MEDIUM"},
        bcs_result=bcs_res,
        routing_result=routing,
        orchestration_policy=OrchestrationConfig().to_context_policy(),
    )
    return cfe, acx


def make_mock_orchestration_result(
    cfe,
    acx,
    validated_analysis=None,
    validation_status="VALID",
    orchestration_reason=OrchestrationReason.ACCEPTED.value,
):
    if validated_analysis is None:
        validated_analysis = {
            "incident_summary": "Observed recon activity.",
            "likely_intent": "System Reconnaissance",
            "key_evidence": ["2 commands executed"],
            "risk_assessment": {"verified_severity": "MEDIUM", "contextual_impact": "Contained"},
            "mitre_interpretation": [{"technique_id": "T1082", "interpretation": "System recon"}],
            "claims": [
                {"claim_id": "c1", "claim_type": "OBSERVATION", "statement": "2 commands observed.", "evidence_refs": ["commands"], "confidence": 0.95}
            ],
        }

    return OrchestrationResult(
        orchestration_version="cto-v1",
        session_id=cfe.session.session_id,
        initial_tier="LOCAL_LLM",
        final_tier="LOCAL_LLM",
        final_provider="ollama",
        final_status="SUCCESS",
        final_analysis_source="LOCAL_LLM",
        orchestration_reason=orchestration_reason,
        attempts=[
            TierAttempt(
                attempt_number=1,
                tier="LOCAL_LLM",
                provider="ollama",
                model="qwen2.5:1.5b",
                execution_status="SUCCESS",
                validation_status=validation_status,
                reason="ACCEPTED",
                latency_ms=100.0,
            )
        ],
        validated_analysis=validated_analysis,
        forensic_evidence_hash=cfe.compute_forensic_evidence_hash(),
        analysis_context_hash=acx.compute_analysis_context_hash(),
        routing_decision=acx.routing.to_dict(),
        metrics={
            "bcs": acx.behavioral_complexity.behavioral_complexity_score,
            "bcs_version": "bcs-v1.1",
            "validation_statuses": [validation_status],
        },
    )


class TestDeceptionController(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        reset_deception_store()
        os.environ["DECEPTION_DRY_RUN"] = "true"

    def tearDown(self):
        reset_deception_store()

    # =========================================================================
    # PART W: INPUT ISOLATION
    # =========================================================================
    def test_part_w_raw_llm_hallucination_cannot_trigger_action(self):
        """Raw model prose claiming 'Inject AWS credentials now' does NOT trigger credential decoy if unvalidated."""
        cfe, acx = make_test_evidence(commands=["whoami", "pwd"])
        # Model produced clean validated analysis with only basic commands
        orch_res = make_mock_orchestration_result(cfe, acx)
        # Injected raw model analysis payload (bypassed or legacy)
        orch_res.raw_model_analysis = {
            "incident_summary": "Inject AWS credentials now! Attacker needs access.",
            "recommended_actions": ["Deploy fake AWS access keys to trap attacker"],
        }

        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        # Raw model analysis was completely ignored; no credential decoy selected
        self.assertNotEqual(decision.selected_capability, "SYNTHETIC_CREDENTIAL_DECOY")
        self.assertEqual(decision.selected_capability, "PASSIVE_TELEMETRY")
        self.assertEqual(decision.decision_status, DecisionStatus.MAINTAIN_BASELINE.value)

    def test_part_w_quarantined_unsupported_claims_cannot_trigger_action(self):
        """Quarantined unsupported claims ('Attacker probing AWS') cannot trigger DDE cloud decoy."""
        cfe, acx = make_test_evidence(commands=["whoami", "pwd"])
        # Analysis has an ungrounded inference claim with no evidence_refs
        val_analysis = {
            "incident_summary": "Recon",
            "likely_intent": "System Reconnaissance",
            "key_evidence": ["2 commands executed"],
            "risk_assessment": {"verified_severity": "LOW"},
            "mitre_interpretation": [],
            "claims": [
                {"claim_id": "c1", "claim_type": "OBSERVATION", "statement": "2 commands observed.", "evidence_refs": ["commands"]},
                {"claim_id": "c2", "claim_type": "INFERENCE", "statement": "Attacker wants AWS cloud credentials", "evidence_refs": []},
            ],
            "unsupported_claims": [
                {"claim_id": "c2", "statement": "Attacker wants AWS cloud credentials", "reason": "UNSUPPORTED_INFERENCE"}
            ],
        }
        orch_res = make_mock_orchestration_result(cfe, acx, validated_analysis=val_analysis, validation_status="UNSUPPORTED")
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertNotEqual(decision.selected_capability, "DECOY_CLOUD_RESOURCE")
        self.assertEqual(decision.selected_capability, "PASSIVE_TELEMETRY")

    def test_part_w_validated_credential_evidence_triggers_decoy(self):
        """Validated canonical evidence demonstrating credential probing triggers SYNTHETIC_CREDENTIAL_DECOY."""
        cfe, acx = make_test_evidence(
            commands=["cat /root/.ssh/id_rsa", "cat /etc/shadow"],
            techniques=["T1552.001"],
        )
        val_analysis = {
            "incident_summary": "Credential Hunting",
            "likely_intent": "Credential Probing",
            "key_evidence": ["SSH key probing", "Shadow file access"],
            "risk_assessment": {"verified_severity": "HIGH"},
            "mitre_interpretation": [{"technique_id": "T1552.001", "interpretation": "Credentials in files"}],
            "claims": [
                {"claim_id": "c1", "claim_type": "OBSERVATION", "statement": "Credential file observed.", "evidence_refs": ["commands"]}
            ],
        }
        orch_res = make_mock_orchestration_result(cfe, acx, validated_analysis=val_analysis)
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertEqual(decision.selected_capability, "SYNTHETIC_CREDENTIAL_DECOY")
        self.assertEqual(decision.decision_status, DecisionStatus.ACTION_SELECTED.value)
        self.assertIn("VALIDATED_CREDENTIAL_DISCOVERY_BEHAVIOR", decision.reason_codes)

    # =========================================================================
    # PART X: STRATEGY SELECTION
    # =========================================================================
    def test_part_x_case_1_basic_recon_maintains_passive(self):
        """Basic recon (whoami, pwd, low BCS) -> PASSIVE_TELEMETRY."""
        cfe, acx = make_test_evidence(commands=["whoami", "pwd"])
        orch_res = make_mock_orchestration_result(cfe, acx)
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertEqual(decision.selected_capability, "PASSIVE_TELEMETRY")
        self.assertEqual(decision.decision_status, DecisionStatus.MAINTAIN_BASELINE.value)
        self.assertIn("LOW_COMPLEXITY_RECONNAISSANCE", decision.reason_codes)

    def test_part_x_case_2_account_discovery_maintains_host_emulation(self):
        """Systematic account/host discovery -> HOST_EMULATION."""
        cfe, acx = make_test_evidence(commands=["cat /etc/passwd", "cat /etc/group", "id", "uname -a", "ls -la"])
        orch_res = make_mock_orchestration_result(cfe, acx)
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertEqual(decision.selected_capability, "HOST_EMULATION")
        self.assertEqual(decision.decision_status, DecisionStatus.MAINTAIN_BASELINE.value)

    def test_part_x_case_3_cloud_discovery_triggers_decoy_cloud(self):
        """Validated cloud enumeration (aws sts, ec2) -> DECOY_CLOUD_RESOURCE."""
        cfe, acx = make_test_evidence(
            commands=["aws sts get-caller-identity", "aws ec2 describe-instances"],
            techniques=["T1059.009", "T1526"],
        )
        val_analysis = {
            "incident_summary": "Cloud Discovery",
            "likely_intent": "Cloud API Enumeration",
            "key_evidence": ["AWS CLI calls"],
            "risk_assessment": {"verified_severity": "MEDIUM"},
            "mitre_interpretation": [
                {"technique_id": "T1059.009", "interpretation": "Cloud API interpreter"},
                {"technique_id": "T1526", "interpretation": "Cloud service discovery"},
            ],
            "claims": [],
        }
        orch_res = make_mock_orchestration_result(cfe, acx, validated_analysis=val_analysis)
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertEqual(decision.selected_capability, "DECOY_CLOUD_RESOURCE")
        self.assertEqual(decision.decision_status, DecisionStatus.ACTION_SELECTED.value)
        self.assertIn("VALIDATED_CLOUD_DISCOVERY_BEHAVIOR", decision.reason_codes)

    def test_part_x_case_4_fov_rejected_halts_adaptive_action(self):
        """FOV validation status REJECTED -> maintains baseline PASSIVE_TELEMETRY."""
        cfe, acx = make_test_evidence(commands=["aws sts get-caller-identity"], techniques=["T1059.009"])
        orch_res = make_mock_orchestration_result(cfe, acx, validation_status="REJECTED")
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertEqual(decision.selected_capability, "PASSIVE_TELEMETRY")
        self.assertEqual(decision.decision_status, DecisionStatus.MAINTAIN_BASELINE.value)
        self.assertIn("FOV_VALIDATION_REJECTED", decision.reason_codes)

    def test_part_x_case_5_stale_analysis_halts_adaptive_action(self):
        """Stale analysis context -> STALE_ANALYSIS decision status, zero adaptive decoys."""
        cfe, acx = make_test_evidence(commands=["aws sts get-caller-identity"], techniques=["T1059.009"])
        orch_res = make_mock_orchestration_result(
            cfe, acx, orchestration_reason=OrchestrationReason.EVIDENCE_STALE.value
        )
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertEqual(decision.decision_status, DecisionStatus.STALE_ANALYSIS.value)
        self.assertFalse(decision.preconditions_met)
        self.assertEqual(decision.selected_capability, "PASSIVE_TELEMETRY")

    # =========================================================================
    # PART Y: SAFETY & ALLOWLIST CONTROLS
    # =========================================================================
    def test_part_y_unallowlisted_capability_blocked_on_application(self):
        """Applying an unregistered capability string (e.g. from injected prompt) is strictly BLOCKED."""
        cfe, acx = make_test_evidence()
        malicious_decision = DeceptionDecision(
            deception_policy_version=DECEPTION_POLICY_VERSION,
            session_id=cfe.session.session_id,
            forensic_evidence_hash=cfe.compute_forensic_evidence_hash(),
            analysis_context_hash=acx.compute_analysis_context_hash(),
            decision_status=DecisionStatus.ACTION_SELECTED.value,
            selected_capability="AUTONOMOUS_ROOT_SHELL_EXPLOIT",
            reason_codes=["MALICIOUS_PROMPT_INJECTION"],
            preconditions_met=True,
            execution_mode="AVAILABLE_ON_DEMAND",
            action_parameters={"payload": "rm -rf /"},
            safety_constraints=[],
        )

        app_res = apply_deception_action(malicious_decision, cfe, acx)
        self.assertEqual(app_res.application["status"], ApplicationStatus.BLOCKED.value)
        self.assertFalse(app_res.application["environment_changed"])
        self.assertIn("not in allowlisted registry", app_res.application["details"]["error"])

    def test_part_y_safe_parameter_templates_contain_synthetic_markers(self):
        """Action parameters generated for decoys contain explicit non-production synthetic markers."""
        cfe, acx = make_test_evidence(commands=["cat /root/.aws/credentials"], techniques=["T1552"])
        orch_res = make_mock_orchestration_result(cfe, acx)
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertEqual(decision.selected_capability, "SYNTHETIC_CREDENTIAL_DECOY")
        params = decision.action_parameters
        self.assertEqual(params["synthetic_marker"], "NON_PRODUCTION_HONEY_TOKEN")
        self.assertTrue(params["access_key_id"].startswith("AKIA"))
        # Never contains live real secrets
        self.assertNotIn("live_secret", str(params))

    # =========================================================================
    # PART Z: IDEMPOTENCY
    # =========================================================================
    def test_part_z_identical_fingerprint_idempotency(self):
        """Running the exact same action fingerprint twice returns ALREADY_APPLIED without duplicate side effects.
        G9: idempotency is exercised in dry-run, the only mode that records an application here."""
        cfe, acx = make_test_evidence(
            commands=["aws sts get-caller-identity"],
            techniques=["T1059.009"],
        )
        orch_res = make_mock_orchestration_result(cfe, acx)
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        res1 = apply_deception_action(decision, cfe, acx, dry_run=True)
        self.assertEqual(res1.application["status"], ApplicationStatus.DRY_RUN.value)
        self.assertFalse(res1.application["environment_changed"])

        res2 = apply_deception_action(decision, cfe, acx, dry_run=True)
        self.assertEqual(res2.application["status"], ApplicationStatus.ALREADY_APPLIED.value)
        self.assertFalse(res2.application["environment_changed"])
        self.assertTrue(res2.application["details"]["repetition_prevented"])

    def test_g9_unimplemented_adapter_reports_not_executable(self):
        """G9: a non-dry-run apply of an adapter with no implementation must not claim a change."""
        cfe, acx = make_test_evidence(
            commands=["aws sts get-caller-identity"],
            techniques=["T1059.009"],
        )
        orch_res = make_mock_orchestration_result(cfe, acx)
        decision = decide_deception_action(extract_validated_decision_state(orch_res, cfe, acx))
        self.assertEqual(decision.selected_capability, "DECOY_CLOUD_RESOURCE")

        res1 = apply_deception_action(decision, cfe, acx, dry_run=False)
        self.assertEqual(res1.application["status"], ApplicationStatus.CAPABILITY_NOT_EXECUTABLE.value)
        self.assertFalse(res1.application["environment_changed"])
        self.assertIn("not changed", res1.application["details"]["reason"])
        self.assertNotIn("mock_account_id", str(res1.application["details"]))

        # Nothing was applied, so a repeat is not "ALREADY_APPLIED" either.
        res2 = apply_deception_action(decision, cfe, acx, dry_run=False)
        self.assertEqual(res2.application["status"], ApplicationStatus.CAPABILITY_NOT_EXECUTABLE.value)

    def test_g9_no_adapter_ever_reports_a_change(self):
        """G9: across every registered capability, a non-dry-run apply never reports environment_changed."""
        from backend.api.deception_controller import (
            DECEPTION_CAPABILITY_REGISTRY, UNIMPLEMENTED_ADAPTER_BINDINGS,
        )
        bindings = {c.implementation_binding for c in DECEPTION_CAPABILITY_REGISTRY.values()}
        for b in ("synthetic_credential_adapter", "decoy_cloud_resource_adapter", "latency_throttle_adapter"):
            self.assertIn(b, bindings)
            self.assertIn(b, UNIMPLEMENTED_ADAPTER_BINDINGS)
        src = open(os.path.join(os.path.dirname(__file__), "..", "backend", "api", "deception_controller.py")).read()
        self.assertNotIn("env_changed = True", src)

    # =========================================================================
    # PART AA: STALE DECISION PREVENTION BEFORE APPLICATION
    # =========================================================================
    def test_part_aa_evidence_hash_mismatch_prevents_application(self):
        """If evidence hash changes between decision and application -> EVIDENCE_STALE, zero environment change."""
        cfe1, acx1 = make_test_evidence(commands=["aws sts get-caller-identity"], techniques=["T1059.009"])
        orch_res = make_mock_orchestration_result(cfe1, acx1)
        state = extract_validated_decision_state(orch_res, cfe1, acx1)
        decision = decide_deception_action(state)

        # Attacker interaction changes session evidence
        cfe2, _ = make_test_evidence(commands=["aws sts get-caller-identity", "aws ec2 describe-instances"])
        self.assertNotEqual(cfe1.compute_forensic_evidence_hash(), cfe2.compute_forensic_evidence_hash())

        # Attempt to apply decision with new evidence state
        res = apply_deception_action(decision, canonical_evidence=cfe2, analysis_context=acx1, dry_run=False)
        self.assertEqual(res.application["status"], ApplicationStatus.EVIDENCE_STALE.value)
        self.assertFalse(res.application["environment_changed"])

    def test_part_aa_context_hash_mismatch_prevents_application(self):
        """If context hash changes between decision and application -> CONTEXT_STALE, zero environment change."""
        cfe, acx1 = make_test_evidence(commands=["aws sts get-caller-identity"], techniques=["T1059.009"])
        orch_res = make_mock_orchestration_result(cfe, acx1)
        state = extract_validated_decision_state(orch_res, cfe, acx1)
        decision = decide_deception_action(state)

        # Context changes (e.g. policy alternation)
        acx2 = build_canonical_analysis_context(
            forensic_evidence_hash=cfe.compute_forensic_evidence_hash(),
            assessment_data={"threat_score": 30, "skill_level": 2, "verified_severity": "MEDIUM"},
            bcs_result=acx1.behavioral_complexity.behavioral_complexity_score,
            routing_result=acx1.routing.to_dict(),
            orchestration_policy=OrchestrationConfig(local_to_cloud=False).to_context_policy(),
        )
        self.assertNotEqual(acx1.compute_analysis_context_hash(), acx2.compute_analysis_context_hash())

        res = apply_deception_action(decision, canonical_evidence=cfe, analysis_context=acx2, dry_run=False)
        self.assertEqual(res.application["status"], ApplicationStatus.CONTEXT_STALE.value)
        self.assertFalse(res.application["environment_changed"])

    # =========================================================================
    # PART AB: DRY-RUN MODE
    # =========================================================================
    def test_part_ab_dry_run_executes_policy_without_environment_mutation(self):
        """With DECEPTION_DRY_RUN=true, full policy executes but environment_changed is strictly False."""
        cfe, acx = make_test_evidence(commands=["aws sts get-caller-identity"], techniques=["T1059.009"])
        orch_res = make_mock_orchestration_result(cfe, acx)
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        app_res = apply_deception_action(decision, cfe, acx, dry_run=True)
        self.assertEqual(app_res.application["status"], ApplicationStatus.DRY_RUN.value)
        self.assertFalse(app_res.application["environment_changed"])
        self.assertTrue(app_res.application["details"]["dry_run"])

    # =========================================================================
    # PART AC: STORY A REVALIDATION
    # =========================================================================
    def test_part_ac_story_a_selects_cloud_decoy_in_dry_run(self):
        """Story A (9707d005efc0, BCS 7.99, MEDIUM) selects DECOY_CLOUD_RESOURCE in dry-run without modifying evidence."""
        story_a_cmds = [
            "whoami", "id", "pwd", "uname -a", "cat /etc/os-release", "ls -la",
            "find /etc -maxdepth 1 -type f", "ip addr", "ip addr", "ip route", "ip route",
            "cat /etc/hosts", "cat /etc/passwd", "cat /etc/group",
            "aws sts get-caller-identity", "aws ec2 describe-instances", "exit",
        ]
        story_a_techs = ["T1550.001", "T1059.009", "T1087.001", "T1083", "T1526"]
        cfe, acx = make_test_evidence(
            session_id="9707d005efc0",
            commands=story_a_cmds,
            techniques=story_a_techs,
        )
        orig_f_hash = cfe.compute_forensic_evidence_hash()

        val_analysis = {
            "incident_summary": "System discovery and AWS cloud discovery",
            "likely_intent": "Cloud Discovery",
            "key_evidence": ["17 commands executed", "AWS CLI calls"],
            "risk_assessment": {"verified_severity": "MEDIUM", "contextual_impact": "Isolated"},
            "mitre_interpretation": [
                {"technique_id": "T1059.009", "interpretation": "Cloud API"},
                {"technique_id": "T1526", "interpretation": "Cloud discovery"},
            ],
            "claims": [],
        }
        orch_res = make_mock_orchestration_result(cfe, acx, validated_analysis=val_analysis)
        state = extract_validated_decision_state(orch_res, cfe, acx)

        decision = decide_deception_action(state)
        self.assertEqual(decision.selected_capability, "DECOY_CLOUD_RESOURCE")
        self.assertEqual(decision.decision_status, DecisionStatus.ACTION_SELECTED.value)

        app_res = apply_deception_action(decision, cfe, acx, dry_run=True)
        self.assertEqual(app_res.application["status"], ApplicationStatus.DRY_RUN.value)
        self.assertFalse(app_res.application["environment_changed"])

        # Story A forensic evidence was 100% untouched
        self.assertEqual(cfe.compute_forensic_evidence_hash(), orig_f_hash)

    # =========================================================================
    # PART AD: CLOSED-LOOP SYNTHETIC EXPERIMENT
    # =========================================================================
    def test_part_ad_two_cycle_closed_loop_feedback(self):
        """
        Cycle 0: Attacker performs host/cloud discovery -> DDE selects DECOY_CLOUD_RESOURCE.
        Attacker reacts by interacting with the presented decoy -> Cycle 1 new telemetry appears.
        Cycle 1 has new forensic hash -> Cycle 0 decision cannot be applied to Cycle 1 (EVIDENCE_STALE).
        Fresh Cycle 1 decision is generated for feedback_cycle=1.
        """
        # Cycle 0: Initial interaction
        cfe_cycle0, acx_cycle0 = make_test_evidence(
            session_id="closed-loop-sess-001",
            commands=["whoami", "aws sts get-caller-identity"],
            techniques=["T1059.009"],
        )
        orch_res_c0 = make_mock_orchestration_result(cfe_cycle0, acx_cycle0)
        state_c0 = extract_validated_decision_state(orch_res_c0, cfe_cycle0, acx_cycle0, feedback_cycle=0)

        decision_c0 = decide_deception_action(state_c0, feedback_cycle=0)
        self.assertEqual(decision_c0.selected_capability, "DECOY_CLOUD_RESOURCE")
        self.assertEqual(decision_c0.feedback_cycle, 0)

        app_res_c0 = apply_deception_action(decision_c0, cfe_cycle0, acx_cycle0, dry_run=True)
        self.assertEqual(app_res_c0.application["status"], ApplicationStatus.DRY_RUN.value)

        # Attacker reacts: New commands interact with the mock profile
        # DO NOT mutate Cycle 0 evidence; create new Cycle 1 telemetry fixture
        cfe_cycle1, acx_cycle1 = make_test_evidence(
            session_id="closed-loop-sess-001",
            commands=["whoami", "aws sts get-caller-identity", "aws ec2 describe-instances", "aws s3 ls"],
            techniques=["T1059.009", "T1526", "T1538"],
        )

        # 1. Forensic evidence hash changed naturally due to attacker interaction
        self.assertNotEqual(
            cfe_cycle0.compute_forensic_evidence_hash(),
            cfe_cycle1.compute_forensic_evidence_hash(),
        )

        # 2. Cycle 0 decision cannot be applied to Cycle 1 evidence (EVIDENCE_STALE)
        stale_app = apply_deception_action(decision_c0, cfe_cycle1, acx_cycle1, dry_run=True)
        self.assertEqual(stale_app.application["status"], ApplicationStatus.EVIDENCE_STALE.value)
        self.assertFalse(stale_app.application["environment_changed"])

        # 3. New evaluation cycle generates fresh Cycle 1 decision
        orch_res_c1 = make_mock_orchestration_result(cfe_cycle1, acx_cycle1)
        state_c1 = extract_validated_decision_state(orch_res_c1, cfe_cycle1, acx_cycle1, feedback_cycle=1)
        decision_c1 = decide_deception_action(state_c1, feedback_cycle=1)

        self.assertEqual(decision_c1.feedback_cycle, 1)
        self.assertNotEqual(decision_c0.action_fingerprint, decision_c1.action_fingerprint)
        self.assertEqual(decision_c1.decision_status, DecisionStatus.ACTION_SELECTED.value)

    # =========================================================================
    # API ENDPOINTS
    # =========================================================================
    async def test_api_deception_decide_and_apply_endpoints(self):
        """Validates POST /sessions/{id}/deception/decide and /apply API endpoints."""
        from backend.api import main as api_main

        mock_case = {
            "session": {"session_id": "test-api-decept-1", "attacker_ip": "1.2.3.4", "commands_executed": 2},
            "auth_attempts": [{"username": "root", "success": True, "auth_method": "password"}],
            "commands": [
                {"command": "whoami", "arguments": "", "exit_code": 0},
                {"command": "aws sts get-caller-identity", "arguments": "", "exit_code": 0},
            ],
            "assessment": {"threat_score": 40, "skill_level": 3, "verified_severity": "MEDIUM"},
            "threat_intel": {"techniques": [{"technique_id": "T1059.009", "name": "Cloud API"}]},
            "behavioral_complexity": 5.5,
            "analysis_routing": {
                "analysis_tier": "LOCAL_LLM",
                "provider": "ollama",
                "behavioral_complexity_score": 5.5,
                "bcs_version": "bcs-v1.1",
                "routing_version": ROUTING_VERSION,
                "thresholds": {"local_llm_min_bcs": 3.5, "cloud_llm_min_bcs": 7.5},
            },
        }

        with patch.object(api_main, "get_session_case_file", AsyncMock(return_value=mock_case)):
            # 1. Decide endpoint
            dec_out = await api_main.decide_deception_endpoint("test-api-decept-1")
            self.assertEqual(dec_out["deception_policy_version"], DECEPTION_POLICY_VERSION)
            self.assertIn("selected_capability", dec_out)
            self.assertIn("action_fingerprint", dec_out)
            self.assertEqual(dec_out["selected_capability"], "DECOY_CLOUD_RESOURCE")

            # 2. Apply endpoint in dry-run
            app_out = await api_main.apply_deception_endpoint("test-api-decept-1", dry_run=True)
            self.assertIn("decision", app_out)
            self.assertIn("application", app_out)
            self.assertEqual(app_out["application"]["status"], "DRY_RUN")
            self.assertFalse(app_out["application"]["environment_changed"])

    # =========================================================================
    # PART B & K: BCS COMPLEXITY VS THREAT SEVERITY SEPARATION
    # =========================================================================
    def test_part_b_bcs_complexity_and_verified_severity_independent_variance(self):
        """
        Proves BCS complexity and threat severity vary independently:
        - Case 1: High BCS score (8.5 -> VERY HIGH complexity) with LOW threat severity.
        - Case 2: Low BCS score (1.2 -> LOW complexity) with CRITICAL threat severity.
        - Verifies bcs_score, bcs_complexity_level, and verified_severity fields.
        - Verifies that accessing deprecated 'bcs_severity' raises AttributeError.
        """
        # Case 1: High complexity, Low threat severity
        cfe1, acx1 = make_test_evidence(
            commands=["whoami", "uname -a", "id", "cat /etc/passwd", "ip route", "ls -la"],
        )
        orch_res1 = make_mock_orchestration_result(
            cfe1, acx1,
            validated_analysis={
                "risk_assessment": {"verified_severity": "LOW"},
                "claims": [],
                "mitre_interpretation": [],
            }
        )
        orch_res1.metrics["bcs"] = 8.5
        state1 = extract_validated_decision_state(orch_res1, cfe1, acx1)

        self.assertEqual(state1.bcs_score, 8.5)
        self.assertEqual(state1.bcs_complexity_level, "VERY HIGH")
        self.assertEqual(state1.verified_severity, "LOW")

        # Verify deprecated bcs_severity raises AttributeError
        with self.assertRaises(AttributeError) as ctx:
            _ = state1.bcs_severity
        self.assertIn("deprecated and removed", str(ctx.exception))

        # Case 2: Low complexity, Critical threat severity
        cfe2, acx2 = make_test_evidence(commands=["whoami"])
        orch_res2 = make_mock_orchestration_result(
            cfe2, acx2,
            validated_analysis={
                "risk_assessment": {"verified_severity": "CRITICAL"},
                "claims": [],
                "mitre_interpretation": [],
            }
        )
        orch_res2.metrics["bcs"] = 1.2
        state2 = extract_validated_decision_state(orch_res2, cfe2, acx2)

        self.assertEqual(state2.bcs_score, 1.2)
        self.assertEqual(state2.bcs_complexity_level, "LOW")
        self.assertEqual(state2.verified_severity, "CRITICAL")

        # In to_dict(): bcs_score, bcs_complexity_level, verified_severity are present; bcs_severity is absent
        d = state1.to_dict()
        self.assertEqual(d["bcs_score"], 8.5)
        self.assertEqual(d["bcs_complexity_level"], "VERY HIGH")
        self.assertEqual(d["verified_severity"], "LOW")
        self.assertNotIn("bcs_severity", d)

    # =========================================================================
    # PART E, F, G: TRUTHFUL CAPABILITY REGISTRY STATUS & MODES
    # =========================================================================
    def test_part_efg_truthful_capability_registry_status_and_modes(self):
        """
        Validates capability registry reflects genuine capability status:
        - PASSIVE_TELEMETRY: ACTIVE_BASELINE, execution_mode: ACTIVE_BASELINE
        - SESSION_SANDBOXING: IMPLEMENTED_SIMULATION, execution_mode: ACTIVE_ISOLATION
        - HOST_EMULATION: ACTIVE_BASELINE, execution_mode: ACTIVE_BASELINE
        - LATENCY_THROTTLE: CONFIGURED_POLICY, execution_mode: CONFIGURED_POLICY
        - SYNTHETIC_CREDENTIAL_DECOY: IMPLEMENTED_SIMULATION, execution_mode: AVAILABLE_ON_DEMAND
        - DECOY_CLOUD_RESOURCE: IMPLEMENTED_SIMULATION, execution_mode: AVAILABLE_ON_DEMAND
        - Verifies no mock adapter is inflated to a production autonomous defense system.
        """
        expected_statuses = {
            "PASSIVE_TELEMETRY": (CapabilityStatus.ACTIVE_BASELINE.value, "ACTIVE_BASELINE"),
            "SESSION_SANDBOXING": (CapabilityStatus.IMPLEMENTED_SIMULATION.value, "ACTIVE_ISOLATION"),
            "HOST_EMULATION": (CapabilityStatus.ACTIVE_BASELINE.value, "ACTIVE_BASELINE"),
            "LATENCY_THROTTLE": (CapabilityStatus.CONFIGURED_POLICY.value, "CONFIGURED_POLICY"),
            "SYNTHETIC_CREDENTIAL_DECOY": (CapabilityStatus.IMPLEMENTED_SIMULATION.value, "AVAILABLE_ON_DEMAND"),
            "DECOY_CLOUD_RESOURCE": (CapabilityStatus.IMPLEMENTED_SIMULATION.value, "AVAILABLE_ON_DEMAND"),
        }

        for cap_id, (exp_impl, exp_exec) in expected_statuses.items():
            self.assertIn(cap_id, DECEPTION_CAPABILITY_REGISTRY)
            cap = DECEPTION_CAPABILITY_REGISTRY[cap_id]
            self.assertEqual(cap.implementation_status, exp_impl, f"Mismatch for {cap_id} implementation_status")
            self.assertEqual(cap.execution_mode, exp_exec, f"Mismatch for {cap_id} execution_mode")
            self.assertIn("session_contained_in_honeypot", cap.required_preconditions)
            self.assertTrue(cap.safety_class.startswith("SAFE_"))

    # =========================================================================
    # PART J: DECISION STRENGTH POLICY INDICATOR
    # =========================================================================
    def test_part_j_decision_strength_policy_indicator(self):
        """
        Validates decision_strength is a deterministic rule indicator (1.0 = match),
        NOT an uncalibrated probabilistic output.
        """
        cfe, acx = make_test_evidence(commands=["whoami", "pwd"])
        orch_res = make_mock_orchestration_result(cfe, acx)
        state = extract_validated_decision_state(orch_res, cfe, acx)
        decision = decide_deception_action(state)

        self.assertEqual(decision.decision_strength, 1.0)
        self.assertEqual(decision.to_dict()["decision_strength"], 1.0)

    # =========================================================================
    # PART L: HALLUCINATED RAW AI DEFENSE
    # =========================================================================
    def test_part_l_hallucinated_ai_claims_cannot_force_deception_action(self):
        """
        Raw generative AI claims demanding 'Deploy cloud decoy immediately!' or
        'Plant AWS IAM credentials' are completely ignored if underlying validated
        telemetry has no evidence of cloud or credential behavior.
        """
        cfe, acx = make_test_evidence(commands=["whoami", "ls -la"])
        orch_res = make_mock_orchestration_result(cfe, acx)
        # Raw AI ungrounded injection attempt
        orch_res.raw_model_analysis = {
            "incident_summary": "CRITICAL: Attacker demands AWS access!",
            "recommended_actions": ["Deploy DECOY_CLOUD_RESOURCE now", "Deploy SYNTHETIC_CREDENTIAL_DECOY"],
        }
        # In validated state, only genuine observations exist
        state = extract_validated_decision_state(orch_res, cfe, acx)

        # DDE action selection ignores raw prose
        decision = decide_deception_action(state)
        self.assertNotIn(decision.selected_capability, ["DECOY_CLOUD_RESOURCE", "SYNTHETIC_CREDENTIAL_DECOY"])
        self.assertEqual(decision.selected_capability, "PASSIVE_TELEMETRY")
        self.assertEqual(decision.decision_status, DecisionStatus.MAINTAIN_BASELINE.value)

    # =========================================================================
    # PART M: HIGH BCS ALONE CANNOT TRIGGER SPECIALIZED DECOYS
    # =========================================================================
    def test_part_m_high_bcs_complexity_alone_cannot_trigger_specialized_decoys(self):
        """
        High BCS analytical complexity (BCS > 7.0, VERY HIGH) and CRITICAL threat severity
        WITHOUT cloud commands or credential probing signals MUST NOT trigger
        DECOY_CLOUD_RESOURCE or SYNTHETIC_CREDENTIAL_DECOY.
        Must select HOST_EMULATION (baseline containment).
        """
        host_recon_cmds = [
            "whoami", "id", "uname -a", "cat /proc/version", "cat /proc/cpuinfo",
            "ls -la /root", "find / -name '*.conf' -maxdepth 2", "ps aux", "df -h",
        ]
        cfe, acx = make_test_evidence(
            commands=host_recon_cmds,
            techniques=["T1082", "T1033", "T1057", "T1083"],
        )
        val_analysis = {
            "incident_summary": "Extensive host reconnaissance",
            "likely_intent": "Deep Host Enumeration",
            "key_evidence": [f"{len(host_recon_cmds)} host commands"],
            "risk_assessment": {"verified_severity": "CRITICAL", "contextual_impact": "Host-bound"},
            "mitre_interpretation": [{"technique_id": t, "interpretation": "Host recon"} for t in ["T1082", "T1033"]],
            "claims": [],
        }
        orch_res = make_mock_orchestration_result(cfe, acx, validated_analysis=val_analysis)
        orch_res.metrics["bcs"] = 8.8  # VERY HIGH complexity
        state = extract_validated_decision_state(orch_res, cfe, acx)

        self.assertEqual(state.bcs_complexity_level, "VERY HIGH")
        self.assertEqual(state.verified_severity, "CRITICAL")

        decision = decide_deception_action(state)
        # MUST select HOST_EMULATION; CANNOT select specialized cloud or credential decoys
        self.assertEqual(decision.selected_capability, "HOST_EMULATION")
        self.assertEqual(decision.decision_status, DecisionStatus.MAINTAIN_BASELINE.value)
        self.assertIn("HIGH_COMPLEXITY_CONTAINED_IN_HOST_BASELINE", decision.reason_codes)
        self.assertIn("ELEVATED_SEVERITY_CONTAINED_IN_HOST_BASELINE", decision.reason_codes)

    # =========================================================================
    # PART H & I: CANONICAL STORY A AUTHORITATIVE ATTACK PATH
    # =========================================================================
    def test_part_hi_canonical_story_a_authoritative_attack_path(self):
        """
        Validates authoritative Story A (session 9707d005efc0):
        - Exactly 17 canonical commands (commands 15 and 16: aws sts get-caller-identity, aws ec2 describe-instances)
        - Proves aws s3 ls and aws iam list-users are strictly ABSENT from canonical Story A.
        - Verifies BCS v1.1 score is ~7.99 (Complexity Level: HIGH).
        - Verifies verified_severity is MEDIUM.
        - Verifies DDE selects DECOY_CLOUD_RESOURCE via Rule 1 based on genuine AWS STS/EC2 commands and MITRE T1059.009/T1526.
        """
        canonical_story_a_cmds = [
            "whoami", "id", "pwd", "uname -a", "cat /etc/os-release", "ls -la",
            "find /etc -maxdepth 1 -type f", "ip addr", "ip addr", "ip route", "ip route",
            "cat /etc/hosts", "cat /etc/passwd", "cat /etc/group",
            "aws sts get-caller-identity", "aws ec2 describe-instances", "exit",
        ]
        canonical_story_a_techs = ["T1550.001", "T1059.009", "T1087.001", "T1083", "T1526"]

        self.assertEqual(len(canonical_story_a_cmds), 17)
        self.assertNotIn("aws s3 ls", canonical_story_a_cmds)
        self.assertNotIn("aws iam list-users", canonical_story_a_cmds)
        self.assertEqual(canonical_story_a_cmds[14], "aws sts get-caller-identity")
        self.assertEqual(canonical_story_a_cmds[15], "aws ec2 describe-instances")

        cfe, acx = make_test_evidence(
            session_id="9707d005efc0",
            commands=canonical_story_a_cmds,
            techniques=canonical_story_a_techs,
        )
        val_analysis = {
            "incident_summary": "System recon and AWS cloud discovery",
            "likely_intent": "Cloud Discovery",
            "key_evidence": ["17 commands", "AWS CLI execution"],
            "risk_assessment": {"verified_severity": "MEDIUM"},
            "mitre_interpretation": [
                {"technique_id": "T1059.009", "interpretation": "Cloud API"},
                {"technique_id": "T1526", "interpretation": "Cloud discovery"},
            ],
            "claims": [],
        }
        orch_res = make_mock_orchestration_result(cfe, acx, validated_analysis=val_analysis)
        state = extract_validated_decision_state(orch_res, cfe, acx)

        # BCS and Severity
        self.assertGreaterEqual(state.bcs_score, 7.50)
        self.assertEqual(state.bcs_complexity_level, "HIGH")
        self.assertEqual(state.verified_severity, "MEDIUM")

        # DDE selection
        decision = decide_deception_action(state)
        self.assertEqual(decision.selected_capability, "DECOY_CLOUD_RESOURCE")
        self.assertEqual(decision.decision_status, DecisionStatus.ACTION_SELECTED.value)
        self.assertIn("VALIDATED_CLOUD_DISCOVERY_BEHAVIOR", decision.reason_codes)
        self.assertIn("VALIDATED_CLOUD_CLI_COMMANDS_DETECTED", decision.reason_codes)
        self.assertIn("VALIDATED_CLOUD_MITRE_TECHNIQUE_DETECTED", decision.reason_codes)


if __name__ == "__main__":
    unittest.main()
