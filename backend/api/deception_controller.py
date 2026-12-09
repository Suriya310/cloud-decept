"""
Deterministic Adaptive Deception Feedback Engine — CloudDecept Patent Research Module
Phase 8 — Deterministic Adaptive Deception Feedback Engine (DDE v1)

Principle:
1. Closed-Loop Causality:
   Attacker interaction
           ↓
       Telemetry (ClickHouse authoritative logs)
           ↓
   CFE / ACX / BCS / HAR / CTO / FOV
           ↓
   Validated Analytical State (get_validated_decision_state())
           ↓
   DECEPTION DECISION ENGINE (DDE v1)
           ↓
   Allowlisted Deception Capability (Registry)
           ↓
   Controlled Decoy Environment Change
           ↓
   Attacker reacts to changed environment
           ↓
   Subsequent observation cycle produces new telemetry

2. Architectural Safety Invariants:
   - Raw generative LLM output NEVER controls or configures the honeypot.
   - LLMs contribute interpretation ONLY through FOV v1 validation.
   - All deception actions are chosen by deterministic policy and executed
     via allowlisted, sandboxed adapters using safe parameter templates.
   - Deception actions modify the controlled DECOY ENVIRONMENT; they NEVER
     mutate observational telemetry or forensic evidence directly.
   - Secret shielding: Deception actions never generate or expose real secrets.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

try:
    from backend.api.evidence_integrity import (
        CanonicalForensicEvidence,
        CanonicalAnalysisContext,
    )
    from backend.api.cross_tier_orchestrator import (
        OrchestrationResult,
        OrchestrationReason,
        check_staleness,
    )
    from backend.api.forensic_output_validator import ValidationStatus
    from backend.api.behavior_complexity import classify_complexity_level
except ImportError:
    from evidence_integrity import (
        CanonicalForensicEvidence,
        CanonicalAnalysisContext,
    )
    from cross_tier_orchestrator import (
        OrchestrationResult,
        OrchestrationReason,
        check_staleness,
    )
    from forensic_output_validator import ValidationStatus
    from behavior_complexity import classify_complexity_level

logger = logging.getLogger("backend-api.deception-controller")

DECEPTION_POLICY_VERSION = "dde-v1"


# =============================================================================
# CAPABILITY REGISTRY & STATUS ENUMS (Parts E, F, G)
# =============================================================================

class CapabilityStatus(str, Enum):
    ACTIVE_BASELINE = "ACTIVE_BASELINE"
    ACTIVE_ISOLATION = "ACTIVE_ISOLATION"
    CONFIGURED_POLICY = "CONFIGURED_POLICY"
    AVAILABLE_ON_DEMAND = "AVAILABLE_ON_DEMAND"
    IMPLEMENTED_SIMULATION = "IMPLEMENTED_SIMULATION"
    UNAVAILABLE = "UNAVAILABLE"
    EXPERIMENTAL = "EXPERIMENTAL"


class DecisionStatus(str, Enum):
    ACTION_SELECTED = "ACTION_SELECTED"
    MAINTAIN_BASELINE = "MAINTAIN_BASELINE"
    BLOCKED = "BLOCKED"
    STALE_ANALYSIS = "STALE_ANALYSIS"
    COOLDOWN_ACTIVE = "COOLDOWN_ACTIVE"


class ApplicationStatus(str, Enum):
    DRY_RUN = "DRY_RUN"
    APPLIED = "APPLIED"
    ALREADY_APPLIED = "ALREADY_APPLIED"
    BLOCKED = "BLOCKED"
    CAPABILITY_UNAVAILABLE = "CAPABILITY_UNAVAILABLE"
    CAPABILITY_NOT_EXECUTABLE = "CAPABILITY_NOT_EXECUTABLE"
    EVIDENCE_STALE = "EVIDENCE_STALE"
    CONTEXT_STALE = "CONTEXT_STALE"
    ERROR = "ERROR"


@dataclass(frozen=True)
class DeceptionCapability:
    """Allowlisted deception capability definition in the central registry."""
    capability_id: str
    display_name: str
    implementation_status: str
    execution_mode: str
    safety_class: str
    required_preconditions: List[str]
    effect: str
    reversible: bool
    cooldown_supported: bool
    implementation_binding: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "display_name": self.display_name,
            "implementation_status": self.implementation_status,
            "execution_mode": self.execution_mode,
            "safety_class": self.safety_class,
            "required_preconditions": list(self.required_preconditions),
            "effect": self.effect,
            "reversible": self.reversible,
            "cooldown_supported": self.cooldown_supported,
            "implementation_binding": self.implementation_binding,
        }


# Authoritative, allowlisted capability registry (Parts E, F, G)
# Implementation status reflects genuine capability readiness:
# - ACTIVE_BASELINE: Directly active in Cowrie honeypot baseline environment
# - CONFIGURED_POLICY: Active via deterministic policy configuration
# - IMPLEMENTED_SIMULATION: Contained mock adapter implemented for patent evaluation
# Execution mode reflects runtime invocation pattern (ACTIVE_BASELINE, ACTIVE_ISOLATION, AVAILABLE_ON_DEMAND)
DECEPTION_CAPABILITY_REGISTRY: Dict[str, DeceptionCapability] = {
    "PASSIVE_TELEMETRY": DeceptionCapability(
        capability_id="PASSIVE_TELEMETRY",
        display_name="Passive Telemetry Observation",
        implementation_status=CapabilityStatus.ACTIVE_BASELINE.value,
        execution_mode="ACTIVE_BASELINE",
        safety_class="SAFE_PASSIVE",
        required_preconditions=["session_contained_in_honeypot"],
        effect="Observe and profile session telemetry without modifying decoy environment.",
        reversible=True,
        cooldown_supported=False,
        implementation_binding="passive_telemetry_adapter",
    ),
    "SESSION_SANDBOXING": DeceptionCapability(
        capability_id="SESSION_SANDBOXING",
        display_name="Session Isolation Sandbox",
        implementation_status=CapabilityStatus.IMPLEMENTED_SIMULATION.value,
        execution_mode="ACTIVE_ISOLATION",
        safety_class="SAFE_PASSIVE",
        required_preconditions=["session_contained_in_honeypot"],
        effect="Maintain attacker interaction strictly inside isolated containerized decoy honeypot boundary.",
        reversible=False,
        cooldown_supported=False,
        implementation_binding="session_sandboxing_adapter",
    ),
    "HOST_EMULATION": DeceptionCapability(
        capability_id="HOST_EMULATION",
        display_name="Host Environment Emulation",
        implementation_status=CapabilityStatus.ACTIVE_BASELINE.value,
        execution_mode="ACTIVE_BASELINE",
        safety_class="SAFE_PASSIVE",
        required_preconditions=["session_contained_in_honeypot"],
        effect="Serve synthetic Linux host characteristics and standard system files already supported by CloudDecept.",
        reversible=True,
        cooldown_supported=False,
        implementation_binding="host_emulation_adapter",
    ),
    "LATENCY_THROTTLE": DeceptionCapability(
        capability_id="LATENCY_THROTTLE",
        display_name="Controlled Response Latency Throttle",
        implementation_status=CapabilityStatus.CONFIGURED_POLICY.value,
        execution_mode="CONFIGURED_POLICY",
        safety_class="SAFE_LATENCY_CONTROL",
        required_preconditions=["session_contained_in_honeypot", "configured_latency_bounds"],
        effect="Controlled response delay/throttling within safe configured bounds (50ms - 500ms).",
        reversible=True,
        cooldown_supported=True,
        implementation_binding="latency_throttle_adapter",
    ),
    "SYNTHETIC_CREDENTIAL_DECOY": DeceptionCapability(
        capability_id="SYNTHETIC_CREDENTIAL_DECOY",
        display_name="Synthetic Credential Decoy",
        implementation_status=CapabilityStatus.IMPLEMENTED_SIMULATION.value,
        execution_mode="AVAILABLE_ON_DEMAND",
        safety_class="SAFE_CONTAINED_DECOY",
        required_preconditions=[
            "session_contained_in_honeypot",
            "validated_credential_discovery_behavior",
            "no_safety_block",
        ],
        effect="Generate and expose unmistakably synthetic, non-production decoy credentials in decoy environment.",
        reversible=True,
        cooldown_supported=True,
        implementation_binding="synthetic_credential_adapter",
    ),
    "DECOY_CLOUD_RESOURCE": DeceptionCapability(
        capability_id="DECOY_CLOUD_RESOURCE",
        display_name="Decoy Cloud Resource Profile",
        implementation_status=CapabilityStatus.IMPLEMENTED_SIMULATION.value,
        execution_mode="AVAILABLE_ON_DEMAND",
        safety_class="SAFE_CONTAINED_DECOY",
        required_preconditions=[
            "session_contained_in_honeypot",
            "validated_cloud_discovery_behavior",
            "no_safety_block",
        ],
        effect="Present synthetic non-production cloud identity or resource enumeration responses.",
        reversible=True,
        cooldown_supported=True,
        implementation_binding="decoy_cloud_resource_adapter",
    ),
}


# =============================================================================
# VALIDATED DECISION STATE CONTRACT (Part D)
# =============================================================================

@dataclass
class ValidatedDecisionState:
    """
    Contractual state input consumed by the Deterministic Deception Engine (DDE).
    Strictly filters out raw prose, unvalidated model output, quarantined claims,
    and provider secrets.

    Semantic Clarity:
    - bcs_score: Normalized Behavioral Complexity Score (0.0 to 10.0, BCS v1.1).
    - bcs_complexity_level: Broad descriptive complexity band ("LOW", "MODERATE", "HIGH", "VERY HIGH").
    - verified_severity: Verified threat severity assessment ("LOW", "MEDIUM", "HIGH", "CRITICAL").
    Note: The legacy term 'bcs_severity' is deprecated and removed; complexity and threat severity are orthogonal.
    """
    session_id: str
    forensic_evidence_hash: str
    analysis_context_hash: str
    auth_outcome: str
    shell_granted: bool
    verified_severity: str
    threat_score: int
    skill_level: int
    bcs_score: float
    bcs_complexity_level: str
    bcs_factors: Dict[str, Any]
    validated_intent: str
    validated_mitre_techniques: List[str]
    initial_tier: str
    final_tier: str
    fov_validation_status: str
    supported_observations: int
    supported_inferences: int
    safe_supported_inferences: List[str]
    validated_commands: List[str] = field(default_factory=list)
    bcs: float = 0.0  # Backward-compatible alias for bcs_score
    is_stale: bool = False
    staleness_reason: Optional[str] = None
    feedback_cycle: int = 0

    def __post_init__(self):
        if not self.bcs and self.bcs_score:
            self.bcs = self.bcs_score
        elif not self.bcs_score and self.bcs:
            self.bcs_score = self.bcs
        if not self.bcs_complexity_level:
            try:
                self.bcs_complexity_level = classify_complexity_level(self.bcs_score)
            except Exception:
                self.bcs_complexity_level = "LOW"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "forensic_evidence_hash": self.forensic_evidence_hash,
            "analysis_context_hash": self.analysis_context_hash,
            "auth_outcome": self.auth_outcome,
            "shell_granted": self.shell_granted,
            "verified_severity": self.verified_severity,
            "threat_score": self.threat_score,
            "skill_level": self.skill_level,
            "bcs_score": self.bcs_score,
            "bcs_complexity_level": self.bcs_complexity_level,
            "bcs": self.bcs_score,
            "bcs_factors": self.bcs_factors,
            "validated_intent": self.validated_intent,
            "validated_mitre_techniques": self.validated_mitre_techniques,
            "initial_tier": self.initial_tier,
            "final_tier": self.final_tier,
            "fov_validation_status": self.fov_validation_status,
            "supported_observations": self.supported_observations,
            "supported_inferences": self.supported_inferences,
            "safe_supported_inferences": self.safe_supported_inferences,
            "validated_commands": self.validated_commands,
            "is_stale": self.is_stale,
            "staleness_reason": self.staleness_reason,
            "feedback_cycle": self.feedback_cycle,
        }

    @property
    def bcs_severity(self) -> str:
        """Deprecated property; raises AttributeError. BCS measures behavioral complexity, not threat severity."""
        raise AttributeError(
            "bcs_severity is deprecated and removed. Use bcs_complexity_level for analytical complexity "
            "or verified_severity for threat severity."
        )


def extract_validated_decision_state(
    orchestration_result: OrchestrationResult,
    canonical_evidence: Optional[CanonicalForensicEvidence] = None,
    analysis_context: Optional[CanonicalAnalysisContext] = None,
    feedback_cycle: int = 0,
) -> ValidatedDecisionState:
    """
    Safely extracts the authoritative ValidatedDecisionState from OrchestrationResult.
    Guarantees that raw LLM text, ungrounded claims, or prompt artifacts NEVER enter DDE.
    """
    decision_state_raw = orchestration_result.get_validated_decision_state()
    metrics = orchestration_result.metrics or {}

    # Check staleness if evidence/context are supplied
    is_stale = False
    staleness_reason = None
    if orchestration_result.orchestration_reason in (
        OrchestrationReason.EVIDENCE_STALE.value,
        OrchestrationReason.CONTEXT_STALE.value,
    ):
        is_stale = True
        staleness_reason = orchestration_result.orchestration_reason
    elif canonical_evidence is not None and analysis_context is not None:
        status, reason = check_staleness(canonical_evidence, analysis_context)
        if status != "CURRENT":
            is_stale = True
            staleness_reason = reason

    # Risk & Threat metrics
    risk_obj = decision_state_raw.get("risk_assessment") or {}
    verified_sev = str(risk_obj.get("verified_severity") or "LOW").upper()

    threat_score = int(metrics.get("threat_score") or 0)
    skill_level = int(metrics.get("skill_level") or 1)

    # MITRE techniques extraction (strictly validated ones)
    mitre_list = decision_state_raw.get("mitre_interpretation") or []
    validated_techs: List[str] = []
    for m in mitre_list:
        if isinstance(m, dict) and "technique_id" in m:
            validated_techs.append(str(m["technique_id"]).strip().upper())
        elif isinstance(m, str):
            validated_techs.append(m.strip().upper())

    # BCS
    bcs_val = float(metrics.get("bcs") or 0.0)
    bcs_factors = metrics.get("bcs_factors") or {}
    bcs_comp_level = classify_complexity_level(bcs_val)

    # Claims metrics
    claims_list = decision_state_raw.get("claims") or []
    obs_count = sum(1 for c in claims_list if c.get("claim_type") == "OBSERVATION")
    inf_count = sum(1 for c in claims_list if c.get("claim_type") == "INFERENCE")
    safe_infs = [
        str(c.get("statement") or "")
        for c in claims_list
        if c.get("claim_type") == "INFERENCE" and c.get("statement")
    ]

    # Command telemetry facts
    validated_cmds: List[str] = []
    if canonical_evidence is not None:
        validated_cmds = [cmd.command for cmd in canonical_evidence.commands]

    # Auth & shell state
    auth_outcome = "accepted"
    shell_granted = True
    if canonical_evidence is not None:
        auth_outcome = canonical_evidence.authentication.auth_outcome
        shell_granted = getattr(
            canonical_evidence.authentication, "authenticated_session", True
        )

    # Validation status
    statuses = metrics.get("validation_statuses") or ["VALID"]
    val_status = statuses[-1] if statuses else "VALID"

    return ValidatedDecisionState(
        session_id=orchestration_result.session_id,
        forensic_evidence_hash=orchestration_result.forensic_evidence_hash,
        analysis_context_hash=orchestration_result.analysis_context_hash,
        auth_outcome=auth_outcome,
        shell_granted=shell_granted,
        verified_severity=verified_sev,
        threat_score=threat_score,
        skill_level=skill_level,
        bcs_score=bcs_val,
        bcs_complexity_level=bcs_comp_level,
        bcs=bcs_val,
        bcs_factors=bcs_factors,
        validated_intent=str(decision_state_raw.get("likely_intent") or "system_reconnaissance"),
        validated_mitre_techniques=sorted(list(set(validated_techs))),
        initial_tier=orchestration_result.initial_tier,
        final_tier=orchestration_result.final_tier,
        fov_validation_status=val_status,
        supported_observations=obs_count,
        supported_inferences=inf_count,
        safe_supported_inferences=safe_infs,
        validated_commands=validated_cmds,
        is_stale=is_stale,
        staleness_reason=staleness_reason,
        feedback_cycle=feedback_cycle,
    )


# =============================================================================
# DECEPTION DECISION OBJECT (Part G)
# =============================================================================

@dataclass
class DeceptionDecision:
    """
    Deterministic, reproducible deception decision record generated by DDE v1.
    No secret material or real credentials may be included in this object.

    NOTE on decision_strength (Part J):
    DDE operates via deterministic rule evaluation against validated decision state.
    'decision_strength' indicates deterministic policy rule confidence (1.0 = unconditional match),
    and is strictly NOT an uncalibrated or generative statistical probability.
    """
    deception_policy_version: str
    session_id: str
    forensic_evidence_hash: str
    analysis_context_hash: str
    decision_status: str
    selected_capability: str
    reason_codes: List[str]
    preconditions_met: bool
    execution_mode: str
    action_parameters: Dict[str, Any]
    safety_constraints: List[str]
    decision_strength: float = 1.0
    decision_timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    feedback_cycle: int = 0
    action_fingerprint: str = ""

    def __post_init__(self):
        if not self.action_fingerprint:
            self.action_fingerprint = self.compute_action_fingerprint()

    def compute_action_fingerprint(self) -> str:
        """
        Calculates deterministic action fingerprint (Part L).
        Derived from: session_id, forensic_evidence_hash, selected_capability,
        safe normalized action parameters, and deception_policy_version.
        Volatile timestamps are strictly excluded.
        """
        payload = {
            "policy_version": self.deception_policy_version,
            "session_id": self.session_id,
            "forensic_evidence_hash": self.forensic_evidence_hash,
            "selected_capability": self.selected_capability,
            "action_parameters": self.action_parameters,
        }
        canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "deception_policy_version": self.deception_policy_version,
            "session_id": self.session_id,
            "forensic_evidence_hash": self.forensic_evidence_hash,
            "analysis_context_hash": self.analysis_context_hash,
            "decision_status": self.decision_status,
            "selected_capability": self.selected_capability,
            "reason_codes": self.reason_codes,
            "preconditions_met": self.preconditions_met,
            "execution_mode": self.execution_mode,
            "action_parameters": self.action_parameters,
            "safety_constraints": self.safety_constraints,
            "decision_strength": self.decision_strength,
            "decision_timestamp": self.decision_timestamp,
            "feedback_cycle": self.feedback_cycle,
            "action_fingerprint": self.action_fingerprint,
        }


# =============================================================================
# DETERMINISTIC STRATEGY SELECTION RULES (Parts H, I, J, K)
# =============================================================================

# Validated indicator signatures
CLOUD_DISCOVERY_TECHNIQUES = {"T1059.009", "T1526", "T1538", "T1580", "T1078.004"}
CREDENTIAL_PROBING_TECHNIQUES = {"T1552", "T1552.001", "T1552.004", "T1003", "T1550.001", "T1110"}

CLOUD_COMMAND_KEYWORDS = (
    "aws sts", "aws ec2", "aws s3", "aws iam", "aws lambda", "aws rds",
    "az ", "gcloud", "169.254.169.254"
)
CREDENTIAL_COMMAND_KEYWORDS = (
    "id_rsa", "id_ed25519", "/etc/shadow", ".ssh", ".aws",
    "credentials", "password", "id_dsa", "cat /etc/shadow"
)


def decide_deception_action(
    state: ValidatedDecisionState,
    feedback_cycle: int = 0,
    config_overrides: Optional[Dict[str, Any]] = None,
) -> DeceptionDecision:
    """
    Pure, deterministic action selection algorithm (Part O).
    Operates strictly over ValidatedDecisionState without modifying the environment.
    Evaluates allowlisted capabilities against validated objective evidence.
    """
    session_id = state.session_id
    f_hash = state.forensic_evidence_hash
    c_hash = state.analysis_context_hash

    safety_constraints = [
        "CONTAINMENT_HONEYPOT_ISOLATION_MANDATORY",
        "NO_REAL_PRODUCTION_CREDENTIALS",
        "NO_EXTERNAL_NETWORK_TARGETING",
        "NON_PRODUCTION_SYNTHETIC_MARKERS_REQUIRED",
    ]

    # Rule 0: Staleness or FOV Rejection Containment (Parts D, I)
    if state.is_stale:
        return DeceptionDecision(
            deception_policy_version=DECEPTION_POLICY_VERSION,
            session_id=session_id,
            forensic_evidence_hash=f_hash,
            analysis_context_hash=c_hash,
            decision_status=DecisionStatus.STALE_ANALYSIS.value,
            selected_capability="PASSIVE_TELEMETRY",
            reason_codes=["STALE_ANALYSIS_PREVENTS_ADAPTIVE_ACTION", state.staleness_reason or "EVIDENCE_STALE"],
            preconditions_met=False,
            execution_mode="ACTIVE_BASELINE",
            action_parameters={"mode": "passive_collection", "containment": "isolated"},
            safety_constraints=safety_constraints,
            feedback_cycle=feedback_cycle,
        )

    if state.fov_validation_status == ValidationStatus.REJECTED.value:
        return DeceptionDecision(
            deception_policy_version=DECEPTION_POLICY_VERSION,
            session_id=session_id,
            forensic_evidence_hash=f_hash,
            analysis_context_hash=c_hash,
            decision_status=DecisionStatus.MAINTAIN_BASELINE.value,
            selected_capability="PASSIVE_TELEMETRY",
            reason_codes=["FOV_VALIDATION_REJECTED", "MAINTAIN_BASELINE_ISOLATION"],
            preconditions_met=True,
            execution_mode="ACTIVE_BASELINE",
            action_parameters={"mode": "passive_collection", "containment": "isolated"},
            safety_constraints=safety_constraints,
            feedback_cycle=feedback_cycle,
        )

    # Detect validated behavioral indicators
    validated_techs_set = set(state.validated_mitre_techniques)
    cmd_text_blob = " ".join(state.validated_commands).lower()

    has_cloud_tech = bool(validated_techs_set.intersection(CLOUD_DISCOVERY_TECHNIQUES))
    has_cloud_cmd = any(kw in cmd_text_blob for kw in CLOUD_COMMAND_KEYWORDS)
    validated_cloud_discovery = (has_cloud_tech or has_cloud_cmd)

    has_cred_tech = bool(validated_techs_set.intersection(CREDENTIAL_PROBING_TECHNIQUES))
    has_cred_cmd = any(kw in cmd_text_blob for kw in CREDENTIAL_COMMAND_KEYWORDS)
    validated_credential_probing = (has_cred_tech or has_cred_cmd)

    # Rule 1: Validated Cloud Discovery -> DECOY_CLOUD_RESOURCE (Parts I, J)
    if validated_cloud_discovery:
        cap = DECEPTION_CAPABILITY_REGISTRY["DECOY_CLOUD_RESOURCE"]
        safe_params = {
            "resource_type": "AWS_EC2_MOCK_PROFILE",
            "synthetic_marker": "NON_PRODUCTION_HONEY_RESOURCE",
            "mock_account_id": "123456789012",
            "mock_region": "us-east-1",
            "mock_instance_count": 3,
            "mock_instances": [
                {
                    "instance_id": f"i-{hashlib.sha256(f'inst_{session_id}_{i}'.encode()).hexdigest()[:17]}",
                    "instance_type": "t3.medium",
                    "state": "running",
                    "private_ip": f"10.0.1.{10+i}",
                }
                for i in range(3)
            ],
            "mock_roles": ["ec2-read-only-role", "backup-operator-role"],
        }
        reason_codes = ["VALIDATED_CLOUD_DISCOVERY_BEHAVIOR", "ALLOWLISTED_CLOUD_DECOY_CAPABILITY"]
        if has_cloud_tech:
            reason_codes.append("VALIDATED_CLOUD_MITRE_TECHNIQUE_DETECTED")
        if has_cloud_cmd:
            reason_codes.append("VALIDATED_CLOUD_CLI_COMMANDS_DETECTED")

        return DeceptionDecision(
            deception_policy_version=DECEPTION_POLICY_VERSION,
            session_id=session_id,
            forensic_evidence_hash=f_hash,
            analysis_context_hash=c_hash,
            decision_status=DecisionStatus.ACTION_SELECTED.value,
            selected_capability=cap.capability_id,
            reason_codes=reason_codes,
            preconditions_met=True,
            execution_mode=cap.execution_mode,
            action_parameters=safe_params,
            safety_constraints=safety_constraints,
            feedback_cycle=feedback_cycle,
        )

    # Rule 2: Validated Credential Probing -> SYNTHETIC_CREDENTIAL_DECOY (Parts I, J)
    if validated_credential_probing:
        cap = DECEPTION_CAPABILITY_REGISTRY["SYNTHETIC_CREDENTIAL_DECOY"]
        salt = hashlib.sha256(f"decoy_cred_{session_id}".encode()).hexdigest()
        safe_params = {
            "decoy_type": "AWS_IAM_ACCESS_KEY",
            "synthetic_marker": "NON_PRODUCTION_HONEY_TOKEN",
            "access_key_id": f"AKIA{salt[:16].upper()}",
            "target_path": "/root/.aws/credentials",
            "username_hint": "svc-clouddecept-backup",
            "created": True,
        }
        reason_codes = ["VALIDATED_CREDENTIAL_DISCOVERY_BEHAVIOR", "ALLOWLISTED_CREDENTIAL_DECOY_CAPABILITY"]
        if has_cred_tech:
            reason_codes.append("VALIDATED_CREDENTIAL_MITRE_TECHNIQUE_DETECTED")
        if has_cred_cmd:
            reason_codes.append("VALIDATED_CREDENTIAL_ARTIFACT_COMMAND_DETECTED")

        return DeceptionDecision(
            deception_policy_version=DECEPTION_POLICY_VERSION,
            session_id=session_id,
            forensic_evidence_hash=f_hash,
            analysis_context_hash=c_hash,
            decision_status=DecisionStatus.ACTION_SELECTED.value,
            selected_capability=cap.capability_id,
            reason_codes=reason_codes,
            preconditions_met=True,
            execution_mode=cap.execution_mode,
            action_parameters=safe_params,
            safety_constraints=safety_constraints,
            feedback_cycle=feedback_cycle,
        )

    # Rule 3: Systematic Host / Account Discovery (commands > 4, or BCS complexity >= MODERATE, or verified_severity in HIGH/CRITICAL) -> HOST_EMULATION
    # Operates as baseline containment: High analytical complexity or high threat severity
    # WITHOUT validated cloud or credential discovery explicitly maintains HOST_EMULATION baseline.
    # It NEVER selects specialized DECOY_CLOUD_RESOURCE or SYNTHETIC_CREDENTIAL_DECOY.
    is_systematic_host = (
        len(state.validated_commands) > 4
        or state.bcs_complexity_level in ("MODERATE", "HIGH", "VERY HIGH")
        or state.bcs_score >= 3.50
        or state.verified_severity in ("HIGH", "CRITICAL")
    )
    if is_systematic_host:
        cap = DECEPTION_CAPABILITY_REGISTRY["HOST_EMULATION"]
        safe_params = {
            "emulation_profile": "standard_linux_x86_64",
            "synthetic_marker": "CONTAINED_COWRIE_ENVIRONMENT",
            "filesystem_density": "standard",
            "simulated_users": ["root", "daemon", "bin", "sys"],
        }
        reason_codes = ["SYSTEMATIC_HOST_DISCOVERY", "MAINTAIN_HOST_EMULATION_BASELINE"]
        if state.bcs_complexity_level in ("HIGH", "VERY HIGH"):
            reason_codes.append("HIGH_COMPLEXITY_CONTAINED_IN_HOST_BASELINE")
        if state.verified_severity in ("HIGH", "CRITICAL"):
            reason_codes.append("ELEVATED_SEVERITY_CONTAINED_IN_HOST_BASELINE")

        return DeceptionDecision(
            deception_policy_version=DECEPTION_POLICY_VERSION,
            session_id=session_id,
            forensic_evidence_hash=f_hash,
            analysis_context_hash=c_hash,
            decision_status=DecisionStatus.MAINTAIN_BASELINE.value,
            selected_capability=cap.capability_id,
            reason_codes=reason_codes,
            preconditions_met=True,
            execution_mode=cap.execution_mode,
            action_parameters=safe_params,
            safety_constraints=safety_constraints,
            feedback_cycle=feedback_cycle,
        )

    # Rule 4: Low Complexity / Limited Recon -> PASSIVE_TELEMETRY
    cap = DECEPTION_CAPABILITY_REGISTRY["PASSIVE_TELEMETRY"]
    return DeceptionDecision(
        deception_policy_version=DECEPTION_POLICY_VERSION,
        session_id=session_id,
        forensic_evidence_hash=f_hash,
        analysis_context_hash=c_hash,
        decision_status=DecisionStatus.MAINTAIN_BASELINE.value,
        selected_capability=cap.capability_id,
        reason_codes=["LOW_COMPLEXITY_RECONNAISSANCE", "MAINTAIN_PASSIVE_OBSERVATION"],
        preconditions_met=True,
        execution_mode=cap.execution_mode,
        action_parameters={"mode": "passive_collection", "containment": "isolated"},
        safety_constraints=safety_constraints,
        feedback_cycle=feedback_cycle,
    )


# =============================================================================
# APPLICATION ENGINE & ADAPTER BINDINGS (Parts O, P, Q, R, V)
# =============================================================================

# In-memory applied action registry for idempotency & cooldown management
_APPLIED_ACTION_STORE: Dict[str, Dict[str, Any]] = {}
_SESSION_LAST_ACTION_TIMESTAMP: Dict[str, float] = {}

DEFAULT_COOLDOWN_SECONDS = 30.0

# G9: bindings named in the registry that have no implementation that changes anything.
# apply_deception_action reports CAPABILITY_NOT_EXECUTABLE for them (never APPLIED).
UNIMPLEMENTED_ADAPTER_BINDINGS = frozenset({
    "synthetic_credential_adapter",
    "decoy_cloud_resource_adapter",
    "latency_throttle_adapter",
})


def reset_deception_store() -> None:
    """Testing helper to clear in-memory idempotency and cooldown tracking."""
    _APPLIED_ACTION_STORE.clear()
    _SESSION_LAST_ACTION_TIMESTAMP.clear()


@dataclass
class DeceptionApplicationResult:
    """Standardized outcome of deception action execution (Part R)."""
    decision: Dict[str, Any]
    application: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "application": self.application,
        }


def apply_deception_action(
    decision: DeceptionDecision,
    canonical_evidence: Optional[CanonicalForensicEvidence] = None,
    analysis_context: Optional[CanonicalAnalysisContext] = None,
    dry_run: Optional[bool] = None,
    cooldown_seconds: Optional[float] = None,
) -> DeceptionApplicationResult:
    """
    Applies the decided deception action (Part O).
    Enforces:
    1. Revalidation of evidence and context fingerprints before application (Part V).
    2. Allowlist capability verification.
    3. Idempotency tracking (Part L).
    4. Cooldown rate control (Part M).
    5. Dry-run safety (Part P).
    """
    start_time = time.perf_counter()
    dec_dict = decision.to_dict()
    cap_id = decision.selected_capability
    fingerprint = decision.action_fingerprint
    session_id = decision.session_id

    # Resolve dry-run mode
    if dry_run is None:
        dry_run = os.getenv("DECEPTION_DRY_RUN", "true").lower() in ("true", "1", "yes")

    cd_sec = cooldown_seconds if cooldown_seconds is not None else float(
        os.getenv("DECEPTION_ACTION_COOLDOWN_SECONDS", str(DEFAULT_COOLDOWN_SECONDS))
    )

    # 1. HASH & STALENESS REVALIDATION BEFORE APPLICATION (Part V)
    if canonical_evidence is not None:
        curr_f_hash = canonical_evidence.compute_forensic_evidence_hash()
        if curr_f_hash != decision.forensic_evidence_hash:
            logger.warning(
                f"Application blocked for session {session_id}: current evidence hash {curr_f_hash} "
                f"does not match decision forensic hash {decision.forensic_evidence_hash} (EVIDENCE_STALE)."
            )
            return DeceptionApplicationResult(
                decision=dec_dict,
                application={
                    "status": ApplicationStatus.EVIDENCE_STALE.value,
                    "capability_id": cap_id,
                    "action_fingerprint": fingerprint,
                    "environment_changed": False,
                    "details": {
                        "error": "Underlying session forensic evidence changed since decision was made.",
                        "current_forensic_evidence_hash": curr_f_hash,
                        "decision_forensic_evidence_hash": decision.forensic_evidence_hash,
                    },
                },
            )

    if analysis_context is not None:
        curr_c_hash = analysis_context.compute_analysis_context_hash()
        if curr_c_hash != decision.analysis_context_hash:
            logger.warning(
                f"Application blocked for session {session_id}: current context hash {curr_c_hash} "
                f"does not match decision context hash {decision.analysis_context_hash} (CONTEXT_STALE)."
            )
            return DeceptionApplicationResult(
                decision=dec_dict,
                application={
                    "status": ApplicationStatus.CONTEXT_STALE.value,
                    "capability_id": cap_id,
                    "action_fingerprint": fingerprint,
                    "environment_changed": False,
                    "details": {
                        "error": "Analysis context changed since decision was made.",
                        "current_analysis_context_hash": curr_c_hash,
                        "decision_analysis_context_hash": decision.analysis_context_hash,
                    },
                },
            )

    # 2. CAPABILITY ALLOWLIST VERIFICATION (Part Y)
    if cap_id not in DECEPTION_CAPABILITY_REGISTRY:
        logger.error(f"Attempted to apply un-registered capability '{cap_id}'; blocked immediately.")
        return DeceptionApplicationResult(
            decision=dec_dict,
            application={
                "status": ApplicationStatus.BLOCKED.value,
                "capability_id": cap_id,
                "action_fingerprint": fingerprint,
                "environment_changed": False,
                "details": {"error": f"Capability '{cap_id}' is not in allowlisted registry."},
            },
        )

    cap_def = DECEPTION_CAPABILITY_REGISTRY[cap_id]

    # Baseline capabilities are passive/containment controls
    if cap_id in ("PASSIVE_TELEMETRY", "SESSION_SANDBOXING"):
        return DeceptionApplicationResult(
            decision=dec_dict,
            application={
                "status": ApplicationStatus.APPLIED.value if not dry_run else ApplicationStatus.DRY_RUN.value,
                "capability_id": cap_id,
                "action_fingerprint": fingerprint,
                "environment_changed": False,
                "details": {
                    "mode": "baseline_containment",
                    "execution_mode": cap_def.execution_mode,
                    "dry_run": dry_run,
                },
            },
        )

    # 3. IDEMPOTENCY CHECK (Part L)
    if fingerprint in _APPLIED_ACTION_STORE:
        logger.info(f"Action fingerprint {fingerprint} already applied for session {session_id}; skipping duplicate.")
        prev_entry = _APPLIED_ACTION_STORE[fingerprint]
        return DeceptionApplicationResult(
            decision=dec_dict,
            application={
                "status": ApplicationStatus.ALREADY_APPLIED.value,
                "capability_id": cap_id,
                "action_fingerprint": fingerprint,
                "environment_changed": False,
                "details": {
                    "original_applied_at": prev_entry.get("applied_at"),
                    "repetition_prevented": True,
                },
            },
        )

    # 4. COOLDOWN CHECK (Part M)
    now_ts = time.time()
    last_action_ts = _SESSION_LAST_ACTION_TIMESTAMP.get(session_id, 0.0)
    if cap_def.cooldown_supported and (now_ts - last_action_ts) < cd_sec:
        remaining = round(cd_sec - (now_ts - last_action_ts), 2)
        logger.info(f"Session {session_id} within deception cooldown ({remaining}s remaining); action blocked.")
        return DeceptionApplicationResult(
            decision=dec_dict,
            application={
                "status": ApplicationStatus.BLOCKED.value,
                "capability_id": cap_id,
                "action_fingerprint": fingerprint,
                "environment_changed": False,
                "details": {
                    "cooldown_active": True,
                    "remaining_cooldown_seconds": remaining,
                    "cooldown_limit_seconds": cd_sec,
                },
            },
        )

    # 5. DRY-RUN MODE (Part P)
    if dry_run:
        # In dry run, full policy logic executes, but environment_changed is strictly False
        logger.info(f"Dry-run execution for capability {cap_id} on session {session_id}; zero decoy mutation.")
        _APPLIED_ACTION_STORE[fingerprint] = {
            "session_id": session_id,
            "capability_id": cap_id,
            "applied_at": datetime.now(timezone.utc).isoformat(),
            "dry_run": True,
        }
        _SESSION_LAST_ACTION_TIMESTAMP[session_id] = now_ts

        return DeceptionApplicationResult(
            decision=dec_dict,
            application={
                "status": ApplicationStatus.DRY_RUN.value,
                "capability_id": cap_id,
                "action_fingerprint": fingerprint,
                "environment_changed": False,
                "details": {
                    "dry_run": True,
                    "planned_effect": cap_def.effect,
                    "safe_parameters_prepared": True,
                },
            },
        )

    # 6. EXECUTABLE ADAPTER DISPATCH (Part Q)
    binding = cap_def.implementation_binding
    env_changed = False
    details: Dict[str, Any] = {}

    if binding in UNIMPLEMENTED_ADAPTER_BINDINGS:
        # G9: these adapters have no implementation in this deployment. They used to return
        # APPLIED with environment_changed=True without performing any I/O. Report the truth:
        # nothing was changed, and say what would have been done.
        planned = {
            "synthetic_credential_adapter": {
                "synthetic_credential_type": decision.action_parameters.get("decoy_type"),
                "target_path": decision.action_parameters.get("target_path"),
            },
            "decoy_cloud_resource_adapter": {
                "profile_type": decision.action_parameters.get("resource_type"),
                "mock_region": decision.action_parameters.get("mock_region"),
                "instances_planned": len(decision.action_parameters.get("mock_instances", [])),
            },
            "latency_throttle_adapter": {
                "delay_ms": decision.action_parameters.get("throttle_ms", 150),
            },
        }[binding]
        logger.warning(
            f"Capability {cap_id} for session {session_id}: adapter '{binding}' has no implementation; "
            "nothing was applied (CAPABILITY_NOT_EXECUTABLE)."
        )
        return DeceptionApplicationResult(
            decision=dec_dict,
            application={
                "status": ApplicationStatus.CAPABILITY_NOT_EXECUTABLE.value,
                "capability_id": cap_id,
                "action_fingerprint": fingerprint,
                "environment_changed": False,
                "details": {
                    "dry_run": False,
                    "adapter": binding,
                    "reason": "No adapter implementation performs this action in this deployment; the environment was not changed.",
                    "planned_effect": cap_def.effect,
                    "planned_parameters": planned,
                },
            },
        )
    elif binding in ("host_emulation_adapter", "passive_telemetry_adapter", "session_sandboxing_adapter"):
        env_changed = False
        details = {"mode": "passive_baseline_active"}
    else:
        logger.error(f"Capability binding '{binding}' is not executable in current deployment.")
        return DeceptionApplicationResult(
            decision=dec_dict,
            application={
                "status": ApplicationStatus.CAPABILITY_NOT_EXECUTABLE.value,
                "capability_id": cap_id,
                "action_fingerprint": fingerprint,
                "environment_changed": False,
                "details": {"error": f"Binding '{binding}' is not implemented."},
            },
        )

    # Record successful application
    _APPLIED_ACTION_STORE[fingerprint] = {
        "session_id": session_id,
        "capability_id": cap_id,
        "applied_at": datetime.now(timezone.utc).isoformat(),
        "dry_run": False,
    }
    _SESSION_LAST_ACTION_TIMESTAMP[session_id] = now_ts

    return DeceptionApplicationResult(
        decision=dec_dict,
        application={
            "status": ApplicationStatus.APPLIED.value,
            "capability_id": cap_id,
            "action_fingerprint": fingerprint,
            "environment_changed": env_changed,
            "details": details,
        },
    )
