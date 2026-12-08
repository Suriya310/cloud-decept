"""
Cross-Tier Analysis Orchestrator — CloudDecept Patent Research Module
Phase 7 — Deterministic Cross-Tier Analysis Orchestration

Principle:
HAR decides: "Where should analysis start?" (Initial Route)
CTO decides: "What happens when the selected tier succeeds, fails, produces
             unsupported output, or is rejected by FOV?" (Execution-Time Adaptation)

Orchestration Architecture:
                         BCS v1.1
                             ↓
                           HAR v1
                             ↓
                       INITIAL TIER
                     /      |       \
                  RULE    LOCAL     CLOUD
                    ↓       ↓         ↓
                  Rules   Ollama    Gemini
                            ↓         ↓
                              FOV v1
                                ↓
                       EXECUTION QUALITY
                                ↓
                    CROSS-TIER ORCHESTRATOR
                         /             \
                    ACCEPT          RETRY NEXT
                                      TIER
                                        ↓
                               Deterministic fallback

Guarantees:
1. Directed Acyclic Execution (DAG): At most 2 unique generative tiers; zero loops (no LOCAL->CLOUD->LOCAL).
2. HAR immutability: initial_tier remains preserved from HAR; final_tier records actual execution.
3. Resource-aware: HAR RULE_BASED is terminal (zero generative overhead for low complexity).
4. FOV quality supremacy: Deterministic validation, not model self-confidence, controls escalation.
5. Strict containment: Secret failure or stale evidence never cascades across providers.
6. Truthful provider skip: Misconfigured cloud or unavailable local models are skipped without quota waste.
"""

from __future__ import annotations

import copy
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

try:
    from backend.api.analysis_router import RoutingDecision, ROUTING_VERSION
    from backend.api.llm_providers.ollama_provider import OllamaProvider, OllamaConfig
    from backend.api.llm_providers.gemini_provider import GeminiProvider, GeminiConfig
    from backend.api.evidence_integrity import (
        CanonicalForensicEvidence,
        CanonicalAnalysisContext,
        AnalysisEvidenceView,
        create_analysis_evidence_view,
        SecurityError,
        EVIDENCE_SCHEMA_VERSION,
        ANALYSIS_CONTEXT_VERSION,
        ANALYSIS_EVIDENCE_VERSION,
    )
    from backend.api.forensic_output_validator import (
        validate_forensic_output,
        create_deterministic_validation_envelope,
        ValidationStatus,
        ForensicValidationResult,
        VALIDATION_VERSION,
    )
    from backend.api.analysis_executor import (
        AnalysisExecutionResult,
        execute_session_analysis,
        generate_deterministic_analysis,
        EXECUTION_VERSION,
    )
except ImportError:
    from analysis_router import RoutingDecision, ROUTING_VERSION
    from llm_providers.ollama_provider import OllamaProvider, OllamaConfig
    from llm_providers.gemini_provider import GeminiProvider, GeminiConfig
    from evidence_integrity import (
        CanonicalForensicEvidence,
        CanonicalAnalysisContext,
        AnalysisEvidenceView,
        create_analysis_evidence_view,
        SecurityError,
        EVIDENCE_SCHEMA_VERSION,
        ANALYSIS_CONTEXT_VERSION,
        ANALYSIS_EVIDENCE_VERSION,
    )
    from forensic_output_validator import (
        validate_forensic_output,
        create_deterministic_validation_envelope,
        ValidationStatus,
        ForensicValidationResult,
        VALIDATION_VERSION,
    )
    from analysis_executor import (
        AnalysisExecutionResult,
        execute_session_analysis,
        generate_deterministic_analysis,
        EXECUTION_VERSION,
    )

logger = logging.getLogger("backend-api.cross-tier-orchestrator")

ORCHESTRATION_VERSION = "cto-v1"


# =============================================================================
# REASON CODES & FAILURE CATEGORIES (Part I)
# =============================================================================

class OrchestrationReason(str, Enum):
    # Success / Acceptance
    ACCEPTED = "ACCEPTED"
    ACCEPTED_WITH_UNSUPPORTED_CLAIMS = "ACCEPTED_WITH_UNSUPPORTED_CLAIMS"
    INITIAL_RULE_BASED_ACCEPTED = "INITIAL_RULE_BASED_ACCEPTED"
    INITIAL_LOCAL_ACCEPTED = "INITIAL_LOCAL_ACCEPTED"
    INITIAL_CLOUD_ACCEPTED = "INITIAL_CLOUD_ACCEPTED"
    LOCAL_ESCALATED_CLOUD_ACCEPTED = "LOCAL_ESCALATED_CLOUD_ACCEPTED"
    CLOUD_DEESCALATED_LOCAL_ACCEPTED = "CLOUD_DEESCALATED_LOCAL_ACCEPTED"

    # Local failures
    LOCAL_PROVIDER_UNAVAILABLE = "LOCAL_PROVIDER_UNAVAILABLE"
    LOCAL_PROVIDER_TIMEOUT = "LOCAL_PROVIDER_TIMEOUT"
    LOCAL_PROVIDER_SCHEMA_ERROR = "LOCAL_PROVIDER_SCHEMA_ERROR"
    LOCAL_FORENSIC_VALIDATION_REJECTED = "LOCAL_FORENSIC_VALIDATION_REJECTED"
    LOCAL_OUTPUT_UNUSABLE = "LOCAL_OUTPUT_UNUSABLE"

    # Cloud failures
    CLOUD_PROVIDER_UNAVAILABLE = "CLOUD_PROVIDER_UNAVAILABLE"
    CLOUD_PROVIDER_TIMEOUT = "CLOUD_PROVIDER_TIMEOUT"
    CLOUD_PROVIDER_RATE_LIMIT = "CLOUD_PROVIDER_RATE_LIMIT"
    CLOUD_PROVIDER_AUTH_ERROR = "CLOUD_PROVIDER_AUTH_ERROR"
    CLOUD_PROVIDER_SCHEMA_ERROR = "CLOUD_PROVIDER_SCHEMA_ERROR"
    CLOUD_FORENSIC_VALIDATION_REJECTED = "CLOUD_FORENSIC_VALIDATION_REJECTED"
    CLOUD_OUTPUT_UNUSABLE = "CLOUD_OUTPUT_UNUSABLE"

    # Containment & Integrity
    SECRET_VALIDATION_FAILED = "SECRET_VALIDATION_FAILED"
    EVIDENCE_STALE = "EVIDENCE_STALE"
    CONTEXT_STALE = "CONTEXT_STALE"

    # Terminal Exhaustion
    ALL_GENERATIVE_TIERS_EXHAUSTED = "ALL_GENERATIVE_TIERS_EXHAUSTED"


# =============================================================================
# ORCHESTRATION POLICY CONFIGURATION (Part J)
# =============================================================================

@dataclass(frozen=True)
class OrchestrationConfig:
    """
    Centralized, deterministic configuration governing cross-tier orchestration.
    Loads safely from environment variables with conservative defaults.
    """
    orchestration_version: str = ORCHESTRATION_VERSION
    allow_local: bool = True
    allow_cloud: bool = True
    local_to_cloud: bool = True
    cloud_to_local: bool = True
    max_generative_tiers: int = 2
    unsupported_policy: str = "ACCEPT_IF_USABLE"  # ACCEPT_IF_USABLE | ALWAYS_REJECT | ALWAYS_ESCALATE

    @classmethod
    def from_env(cls) -> OrchestrationConfig:
        def _to_bool(val: Optional[str], default: bool) -> bool:
            if val is None:
                return default
            return str(val).strip().lower() in ("true", "1", "yes", "on")

        allow_local = _to_bool(os.getenv("ORCHESTRATION_ALLOW_LOCAL"), True)
        allow_cloud = _to_bool(os.getenv("ORCHESTRATION_ALLOW_CLOUD"), True)
        local_to_cloud = _to_bool(os.getenv("ORCHESTRATION_LOCAL_TO_CLOUD"), True)
        cloud_to_local = _to_bool(os.getenv("ORCHESTRATION_CLOUD_TO_LOCAL"), True)

        try:
            max_tiers = int(os.getenv("ORCHESTRATION_MAX_GENERATIVE_TIERS") or 2)
            max_tiers = max(1, min(max_tiers, 2))  # Strictly bounded [1, 2]
        except ValueError:
            max_tiers = 2

        unsupported_policy = os.getenv("ORCHESTRATION_UNSUPPORTED_POLICY") or "ACCEPT_IF_USABLE"

        return cls(
            orchestration_version=ORCHESTRATION_VERSION,
            allow_local=allow_local,
            allow_cloud=allow_cloud,
            local_to_cloud=local_to_cloud,
            cloud_to_local=cloud_to_local,
            max_generative_tiers=max_tiers,
            unsupported_policy=unsupported_policy,
        )

    def to_context_policy(self) -> Dict[str, Any]:
        """
        Extracts stable pre-execution policy fields for CanonicalAnalysisContext binding.
        Strictly excludes volatile runtime states (latency, counters, timestamps).
        """
        return {
            "allow_cloud": self.allow_cloud,
            "allow_local": self.allow_local,
            "cloud_to_local": self.cloud_to_local,
            "local_to_cloud": self.local_to_cloud,
            "max_generative_tiers": self.max_generative_tiers,
            "orchestration_version": self.orchestration_version,
            "unsupported_policy": self.unsupported_policy,
        }


# =============================================================================
# DATA STRUCTURES & CONTRACTS (Parts M, N, O)
# =============================================================================

@dataclass
class TierAttempt:
    """Record of a single analytical tier execution attempt."""
    attempt_number: int
    tier: str
    provider: str
    model: Optional[str]
    execution_status: str  # SUCCESS | FALLBACK_RULE_BASED | ERROR | SKIPPED
    validation_status: Optional[str]  # VALID | CORRECTED | UNSUPPORTED | REJECTED | NOT_EXECUTED
    reason: str  # OrchestrationReason or specific failure code
    latency_ms: float
    provider_fallback_used: bool = False
    retry_count: int = 0
    raw_model_analysis: Optional[Dict[str, Any]] = None
    validation_result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

    def attempted_provider(self) -> str:
        """Provider this tier attempt targeted (independent of any rule fallback)."""
        return {"LOCAL_LLM": "ollama", "CLOUD_LLM": "gemini"}.get(self.tier, "rule_engine")

    def answered_model(self) -> Optional[str]:
        """Model whose output was actually produced/validated in this attempt.

        provider/model describe the *executed* result, which is the rule engine
        when a generative attempt failed or was rejected; this keeps the
        generative model that answered visible (e.g. gemini-flash-lite-latest).
        None when no model output was obtained (timeout, HTTP error, skip).
        """
        attempted = self.attempted_provider()
        if attempted == "rule_engine":
            return None  # deterministic tier: no generative model answered
        if self.provider == attempted and self.model and self.model != "rule_engine":
            return self.model
        metrics = (self.validation_result or {}).get("metrics") or {}
        if metrics.get("provider") == attempted and metrics.get("model"):
            return metrics.get("model")
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "attempt_number": self.attempt_number,
            "tier": self.tier,
            "provider": self.provider,
            "model": self.model,
            "attempted_provider": self.attempted_provider(),
            "answered_model": self.answered_model(),
            "execution_status": self.execution_status,
            "validation_status": self.validation_status,
            "reason": self.reason,
            "latency_ms": round(self.latency_ms, 2),
            "provider_fallback_used": self.provider_fallback_used,
            "retry_count": self.retry_count,
            "raw_model_analysis": self.raw_model_analysis,
            "validation_result": self.validation_result,
            "error": self.error,
        }


@dataclass
class OrchestrationResult:
    """
    Authoritative, end-to-end outcome of cross-tier analysis orchestration.
    Preserves initial HAR tier alongside final executed tier and comprehensive attempt trace.
    """
    orchestration_version: str
    session_id: str
    initial_tier: str
    final_tier: str
    final_provider: str
    final_status: str  # SUCCESS | SUCCESS_WITH_UNSUPPORTED_CLAIMS | FALLBACK_RULE_BASED | ERROR
    final_analysis_source: str
    orchestration_reason: str
    attempts: List[TierAttempt]
    validated_analysis: Optional[Dict[str, Any]]
    forensic_evidence_hash: str
    analysis_context_hash: str
    routing_decision: Dict[str, Any]
    metrics: Dict[str, Any]
    raw_model_analysis: Optional[Dict[str, Any]] = None
    fallback_reason: Optional[str] = None
    executed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "orchestration_version": self.orchestration_version,
            "session_id": self.session_id,
            "initial_tier": self.initial_tier,
            "requested_tier": self.initial_tier,
            "final_tier": self.final_tier,
            "executed_tier": self.final_tier,
            "final_provider": self.final_provider,
            "provider": self.final_provider,
            "model": (self.attempts[-1].model if self.attempts else "rule_engine"),
            "final_status": self.final_status,
            "status": self.final_status,
            "final_analysis_source": self.final_analysis_source,
            "orchestration_reason": self.orchestration_reason,
            "attempts": [a.to_dict() for a in self.attempts],
            "validated_analysis": self.validated_analysis,
            "analysis": self.validated_analysis,
            "forensic_evidence_hash": self.forensic_evidence_hash,
            "evidence_hash": self.forensic_evidence_hash,
            "analysis_context_hash": self.analysis_context_hash,
            "routing_decision": self.routing_decision,
            "metrics": self.metrics,
            "raw_model_analysis": self.raw_model_analysis,
            "fallback_reason": self.fallback_reason,
            "executed_at": self.executed_at,
        }

    def get_validated_decision_state(self) -> Dict[str, Any]:
        """
        Returns the safe validated analytical state for downstream consumers (e.g., adaptive deception).
        Consists strictly of validated claims / validated deterministic + generative interpretation.
        Excludes raw_model_analysis, quarantined_claims, and rejected_claims.
        """
        return copy.deepcopy(self.validated_analysis or {})



# =============================================================================
# DETERMINISTIC USEFULNESS & REASON CLASSIFIERS (Parts G, H, I)
# =============================================================================

def is_validated_output_usable(validation_result: Union[ForensicValidationResult, Dict[str, Any]]) -> bool:
    """
    Evaluates whether an UNSUPPORTED validation result is usable without escalation (Part G).
    Deterministic rule:
      1. supported_observations > 0
      2. contradicted_claims == 0
      3. rejected_claims == 0
      4. validated key_evidence is non-empty and protected facts remain intact.
    Does NOT depend on model self-confidence.
    """
    if isinstance(validation_result, dict):
        summary = validation_result.get("validation_summary") or {}
        status = validation_result.get("validation_status")
        val_analysis = validation_result.get("validated_analysis") or {}
    else:
        summary = validation_result.validation_summary or {}
        status = validation_result.validation_status
        val_analysis = validation_result.validated_analysis or {}

    if status != ValidationStatus.UNSUPPORTED.value:
        return True

    supported_obs = summary.get("supported_observations", 0)
    contradicted = summary.get("contradicted_claims", 0)
    rejected_claims = summary.get("rejected_claims", 0)

    if supported_obs <= 0:
        return False
    if contradicted > 0 or rejected_claims > 0:
        return False

    key_ev = val_analysis.get("key_evidence", [])
    if not key_ev:
        return False

    return True


def classify_tier_failure_reason(tier: str, exec_res: AnalysisExecutionResult) -> str:
    """
    Maps tier execution outcome and fallback strings to standard reason categories (Part I).
    """
    fb = str(exec_res.fallback_reason or "")
    val_status = None
    if exec_res.validation_result:
        val_status = exec_res.validation_result.get("validation_status")

    if "SECRET_VALIDATION_FAILED" in fb:
        return OrchestrationReason.SECRET_VALIDATION_FAILED.value
    if "EVIDENCE_STALE" in fb:
        return OrchestrationReason.EVIDENCE_STALE.value
    if "CONTEXT_STALE" in fb:
        return OrchestrationReason.CONTEXT_STALE.value

    if tier == "LOCAL_LLM":
        if val_status == ValidationStatus.REJECTED.value:
            return OrchestrationReason.LOCAL_FORENSIC_VALIDATION_REJECTED.value
        if "Timeout" in fb or "timed out" in fb.lower():
            return OrchestrationReason.LOCAL_PROVIDER_TIMEOUT.value
        if "JSONDecodeError" in fb or "Malformed JSON" in fb:
            return OrchestrationReason.LOCAL_PROVIDER_SCHEMA_ERROR.value
        if "Connection" in fb or "unavailable" in fb.lower():
            return OrchestrationReason.LOCAL_PROVIDER_UNAVAILABLE.value
        return OrchestrationReason.LOCAL_PROVIDER_UNAVAILABLE.value

    elif tier == "CLOUD_LLM":
        if val_status == ValidationStatus.REJECTED.value:
            return OrchestrationReason.CLOUD_FORENSIC_VALIDATION_REJECTED.value
        if "429" in fb or "rate limit" in fb.lower():
            return OrchestrationReason.CLOUD_PROVIDER_RATE_LIMIT.value
        if "401" in fb or "403" in fb or "AUTH_ERROR" in fb or "api key" in fb.lower() or exec_res.status == "CLOUD_EXECUTION_PENDING":
            return OrchestrationReason.CLOUD_PROVIDER_AUTH_ERROR.value
        if "Timeout" in fb or "timed out" in fb.lower():
            return OrchestrationReason.CLOUD_PROVIDER_TIMEOUT.value
        if "JSONDecodeError" in fb or "Malformed JSON" in fb:
            return OrchestrationReason.CLOUD_PROVIDER_SCHEMA_ERROR.value
        return OrchestrationReason.CLOUD_PROVIDER_UNAVAILABLE.value

    return OrchestrationReason.ACCEPTED.value


def check_staleness(
    canonical_evidence: CanonicalForensicEvidence,
    analysis_context: CanonicalAnalysisContext,
    stored_forensic_evidence_hash: Optional[str] = None,
    stored_analysis_context_hash: Optional[str] = None,
) -> Tuple[str, Optional[str]]:
    """
    Evaluates staleness state across forensic evidence and analysis context (Parts D, E).
    - EVIDENCE_STALE: current forensic evidence hash does not match stored or context-linked forensic hash.
                      Meaning: underlying reconstructed session evidence changed.
    - CONTEXT_STALE: forensic hashes match, but stored analysis context hash does not match current context hash.
                     Meaning: forensic evidence is unchanged, but deterministic assessment, BCS, HAR, or CTO policy context changed.
    - CURRENT: both forensic evidence and analysis context hashes match stored/linked values.

    Returns:
        (status, reason_code) where status is in ("CURRENT", "EVIDENCE_STALE", "CONTEXT_STALE")
    """
    current_forensic_hash = canonical_evidence.compute_forensic_evidence_hash()
    context_linked_forensic_hash = analysis_context.forensic_evidence_hash
    expected_forensic_hash = stored_forensic_evidence_hash or context_linked_forensic_hash

    if current_forensic_hash != expected_forensic_hash or current_forensic_hash != context_linked_forensic_hash:
        return "EVIDENCE_STALE", OrchestrationReason.EVIDENCE_STALE.value

    current_context_hash = analysis_context.compute_analysis_context_hash()
    if stored_analysis_context_hash is not None and stored_analysis_context_hash != current_context_hash:
        return "CONTEXT_STALE", OrchestrationReason.CONTEXT_STALE.value

    return "CURRENT", None


# =============================================================================
# MAIN CROSS-TIER ORCHESTRATION PIPELINE (Parts C, D, E, F, M, AB)
# =============================================================================

async def orchestrate_session_analysis(
    canonical_evidence: CanonicalForensicEvidence,
    analysis_context: CanonicalAnalysisContext,
    fact_block: Optional[Dict[str, Any]] = None,
    routing_decision: Optional[Union[RoutingDecision, Dict[str, Any]]] = None,
    ollama_provider: Optional[OllamaProvider] = None,
    gemini_provider: Optional[GeminiProvider] = None,
    config: Optional[OrchestrationConfig] = None,
    stored_forensic_evidence_hash: Optional[str] = None,
    stored_analysis_context_hash: Optional[str] = None,
) -> OrchestrationResult:
    """
    Executes deterministic cross-tier orchestration across RULE_BASED, LOCAL_LLM, and CLOUD_LLM.
    Strictly preserves HAR initial routing decision and enforces DAG execution bounds.
    """
    start_total_time = time.perf_counter()
    cfg = config or OrchestrationConfig.from_env()

    session_id = str(canonical_evidence.session.session_id)
    forensic_hash = canonical_evidence.compute_forensic_evidence_hash()
    context_hash = analysis_context.compute_analysis_context_hash()
    resolved_fact_block = fact_block or canonical_evidence.to_dict()

    # Resolve initial HAR routing decision (Part D)
    if routing_decision is not None:
        if isinstance(routing_decision, RoutingDecision):
            routing_dict = routing_decision.to_dict()
            initial_tier = routing_decision.analysis_tier
        else:
            routing_dict = dict(routing_decision)
            initial_tier = str(routing_dict.get("analysis_tier") or "RULE_BASED")
    else:
        routing_dict = analysis_context.routing.to_dict()
        initial_tier = analysis_context.routing.analysis_tier

    initial_tier = initial_tier.upper()

    attempts: List[TierAttempt] = []
    attempted_tiers: List[str] = []
    generative_attempts = 0

    # 0. STALENESS INGRESS CHECK (Parts D, E)
    staleness_status, stale_reason = check_staleness(
        canonical_evidence=canonical_evidence,
        analysis_context=analysis_context,
        stored_forensic_evidence_hash=stored_forensic_evidence_hash,
        stored_analysis_context_hash=stored_analysis_context_hash,
    )
    if staleness_status != "CURRENT" and stale_reason is not None:
        logger.error(
            f"{staleness_status} detected for session {session_id} (reason: {stale_reason}); "
            f"terminating immediately to deterministic rule analysis without generative cascades."
        )
        rule_analysis = generate_deterministic_analysis(resolved_fact_block, reason_note=stale_reason)
        rule_envelope = create_deterministic_validation_envelope(
            canonical_evidence=canonical_evidence,
            analysis_context=analysis_context,
            rule_analysis=rule_analysis.model_dump(),
        )
        attempt_obj = TierAttempt(
            attempt_number=1,
            tier="RULE_BASED",
            provider="rule_engine",
            model="rule_engine",
            execution_status="FALLBACK_RULE_BASED",
            validation_status=rule_envelope.validation_status,
            reason=stale_reason,
            latency_ms=round((time.perf_counter() - start_total_time) * 1000, 2),
            validation_result=rule_envelope.to_dict(),
            error=stale_reason,
        )
        attempts.append(attempt_obj)

        total_latency_ms = round((time.perf_counter() - start_total_time) * 1000, 2)
        metrics = {
            "orchestration_version": cfg.orchestration_version,
            "initial_tier": initial_tier,
            "final_tier": "RULE_BASED",
            "tier_changed": (initial_tier != "RULE_BASED"),
            "attempt_count": 1,
            "generative_attempt_count": 0,
            "local_attempted": False,
            "cloud_attempted": False,
            "rule_fallback_used": True,
            "escalation_used": False,
            "deescalation_used": False,
            "total_orchestration_latency_ms": total_latency_ms,
            "per_attempt_latency": [attempt_obj.latency_ms],
            "validation_statuses": [attempt_obj.validation_status],
            "failure_reason_codes": [stale_reason],
            "provider_models": ["rule_engine"],
            "provider_fallback_usage": [False],
            "forensic_evidence_hash": forensic_hash,
            "analysis_context_hash": context_hash,
            "bcs": analysis_context.behavioral_complexity.behavioral_complexity_score,
            "bcs_version": analysis_context.behavioral_complexity.scoring_version,
            "routing_version": analysis_context.routing.routing_version,
        }
        return OrchestrationResult(
            orchestration_version=cfg.orchestration_version,
            session_id=session_id,
            initial_tier=initial_tier,
            final_tier="RULE_BASED",
            final_provider="rule_engine",
            final_status="FALLBACK_RULE_BASED",
            final_analysis_source="RULE_BASED",
            orchestration_reason=stale_reason,
            attempts=attempts,
            validated_analysis=rule_envelope.validated_analysis,
            forensic_evidence_hash=forensic_hash,
            analysis_context_hash=context_hash,
            routing_decision=routing_dict,
            metrics=metrics,
            raw_model_analysis=None,
            fallback_reason=stale_reason,
        )

    # 1. SECRET SHIELDING CHECK (Part U)
    # If evidence view contains secrets, DO NOT send to any generative tier.
    try:
        aev = create_analysis_evidence_view(canonical_evidence, analysis_context)
        aev.assert_no_secrets()
    except SecurityError as sec_err:
        logger.error(
            f"Orchestration secret shielding failure for session {session_id}: {sec_err}; "
            f"terminating immediately to deterministic rule analysis without generative cascades."
        )
        sec_reason = f"SECRET_VALIDATION_FAILED: {str(sec_err)}"
        rule_analysis = generate_deterministic_analysis(resolved_fact_block, reason_note=sec_reason)
        rule_envelope = create_deterministic_validation_envelope(
            canonical_evidence=canonical_evidence,
            analysis_context=analysis_context,
            rule_analysis=rule_analysis.model_dump(),
        )
        attempt_obj = TierAttempt(
            attempt_number=1,
            tier="RULE_BASED",
            provider="rule_engine",
            model="rule_engine",
            execution_status="FALLBACK_RULE_BASED",
            validation_status=rule_envelope.validation_status,
            reason=OrchestrationReason.SECRET_VALIDATION_FAILED.value,
            latency_ms=round((time.perf_counter() - start_total_time) * 1000, 2),
            validation_result=rule_envelope.to_dict(),
            error=str(sec_err),
        )
        attempts.append(attempt_obj)

        total_latency_ms = round((time.perf_counter() - start_total_time) * 1000, 2)
        metrics = {
            "orchestration_version": cfg.orchestration_version,
            "initial_tier": initial_tier,
            "final_tier": "RULE_BASED",
            "tier_changed": (initial_tier != "RULE_BASED"),
            "attempt_count": 1,
            "generative_attempt_count": 0,
            "local_attempted": False,
            "cloud_attempted": False,
            "rule_fallback_used": True,
            "escalation_used": False,
            "deescalation_used": False,
            "total_orchestration_latency_ms": total_latency_ms,
            "per_attempt_latency": [attempt_obj.latency_ms],
            "validation_statuses": [attempt_obj.validation_status],
            "failure_reason_codes": [OrchestrationReason.SECRET_VALIDATION_FAILED.value],
            "provider_models": ["rule_engine"],
            "provider_fallback_usage": [False],
            "forensic_evidence_hash": forensic_hash,
            "analysis_context_hash": context_hash,
            "bcs": analysis_context.behavioral_complexity.behavioral_complexity_score,
            "bcs_version": analysis_context.behavioral_complexity.scoring_version,
            "routing_version": analysis_context.routing.routing_version,
        }
        return OrchestrationResult(
            orchestration_version=cfg.orchestration_version,
            session_id=session_id,
            initial_tier=initial_tier,
            final_tier="RULE_BASED",
            final_provider="rule_engine",
            final_status="FALLBACK_RULE_BASED",
            final_analysis_source="RULE_BASED",
            orchestration_reason=OrchestrationReason.SECRET_VALIDATION_FAILED.value,
            attempts=attempts,
            validated_analysis=rule_envelope.validated_analysis,
            forensic_evidence_hash=forensic_hash,
            analysis_context_hash=context_hash,
            routing_decision=routing_dict,
            metrics=metrics,
            raw_model_analysis=None,
            fallback_reason=sec_reason,
        )

    # 2. INITIAL RULE_BASED ROUTE (Part P)
    # Low-complexity sessions remain strictly rule-based; zero LLM calls.
    if initial_tier == "RULE_BASED":
        t_start = time.perf_counter()
        rule_res = await execute_session_analysis(
            fact_block=fact_block,
            routing_decision=routing_dict,
            canonical_evidence=canonical_evidence,
            analysis_context=analysis_context,
            force_tier="RULE_BASED",
        )
        t_latency = round((time.perf_counter() - t_start) * 1000, 2)
        rule_vr = rule_res.validation_result or {}
        attempt_obj = TierAttempt(
            attempt_number=1,
            tier="RULE_BASED",
            provider="rule_engine",
            model="rule_engine",
            execution_status=rule_res.status,
            validation_status=rule_vr.get("validation_status"),
            reason=OrchestrationReason.ACCEPTED.value,
            latency_ms=t_latency,
            validation_result=rule_res.validation_result,
        )
        attempts.append(attempt_obj)

        total_latency_ms = round((time.perf_counter() - start_total_time) * 1000, 2)
        metrics = {
            "orchestration_version": cfg.orchestration_version,
            "initial_tier": "RULE_BASED",
            "final_tier": "RULE_BASED",
            "tier_changed": False,
            "attempt_count": 1,
            "generative_attempt_count": 0,
            "local_attempted": False,
            "cloud_attempted": False,
            "rule_fallback_used": False,
            "escalation_used": False,
            "deescalation_used": False,
            "total_orchestration_latency_ms": total_latency_ms,
            "per_attempt_latency": [t_latency],
            "validation_statuses": [attempt_obj.validation_status],
            "failure_reason_codes": [],
            "provider_models": ["rule_engine"],
            "provider_fallback_usage": [False],
            "forensic_evidence_hash": forensic_hash,
            "analysis_context_hash": context_hash,
            "bcs": analysis_context.behavioral_complexity.behavioral_complexity_score,
            "bcs_version": analysis_context.behavioral_complexity.scoring_version,
            "routing_version": analysis_context.routing.routing_version,
        }
        return OrchestrationResult(
            orchestration_version=cfg.orchestration_version,
            session_id=session_id,
            initial_tier="RULE_BASED",
            final_tier="RULE_BASED",
            final_provider="rule_engine",
            final_status="SUCCESS",
            final_analysis_source="RULE_BASED",
            orchestration_reason=OrchestrationReason.INITIAL_RULE_BASED_ACCEPTED.value,
            attempts=attempts,
            validated_analysis=rule_res.validated_analysis,
            forensic_evidence_hash=forensic_hash,
            analysis_context_hash=context_hash,
            routing_decision=routing_dict,
            metrics=metrics,
            raw_model_analysis=None,
        )

    # Helper to check if a tier is permitted to execute
    def _is_tier_permitted(t: str) -> bool:
        if t == "LOCAL_LLM":
            return cfg.allow_local
        if t == "CLOUD_LLM":
            return cfg.allow_cloud
        return True

    # Helper to check provider readiness without unnecessary network call (Part W)
    def _is_provider_ready(t: str) -> bool:
        if t == "CLOUD_LLM":
            prov = gemini_provider or GeminiProvider()
            health = prov.check_health_sync()
            return health.status == "CONFIGURED"
        return True

    # Helper to execute a single tier
    async def _execute_tier(t: str) -> AnalysisExecutionResult:
        return await execute_session_analysis(
            fact_block=fact_block,
            routing_decision=routing_dict,
            canonical_evidence=canonical_evidence,
            analysis_context=analysis_context,
            ollama_provider=ollama_provider,
            gemini_provider=gemini_provider,
            force_tier=t,
        )

    # Orchestration execution state
    target_tier = initial_tier
    accepted_result: Optional[AnalysisExecutionResult] = None
    accepted_reason: Optional[str] = None

    while target_tier in ("LOCAL_LLM", "CLOUD_LLM"):
        # Enforce Loop Prevention Invariant (Part E, Y)
        if target_tier in attempted_tiers:
            logger.error(f"Loop prevention triggered: {target_tier} already attempted; breaking to terminal rule fallback.")
            break

        if generative_attempts >= cfg.max_generative_tiers:
            logger.info(f"Max generative tiers limit ({cfg.max_generative_tiers}) reached; breaking to terminal rule fallback.")
            break

        attempted_tiers.append(target_tier)
        generative_attempts += 1
        att_num = len(attempts) + 1

        # Check configuration permission
        if not _is_tier_permitted(target_tier):
            logger.info(f"Tier {target_tier} disabled by orchestration policy; skipping.")
            reason_code = (
                OrchestrationReason.LOCAL_PROVIDER_UNAVAILABLE.value
                if target_tier == "LOCAL_LLM"
                else OrchestrationReason.CLOUD_PROVIDER_UNAVAILABLE.value
            )
            attempts.append(TierAttempt(
                attempt_number=att_num,
                tier=target_tier,
                provider="ollama" if target_tier == "LOCAL_LLM" else "gemini",
                model=None,
                execution_status="SKIPPED",
                validation_status="NOT_EXECUTED",
                reason=reason_code,
                latency_ms=0.0,
            ))
            # Determine alternate tier
            if target_tier == "LOCAL_LLM" and cfg.local_to_cloud and "CLOUD_LLM" not in attempted_tiers:
                target_tier = "CLOUD_LLM"
                continue
            elif target_tier == "CLOUD_LLM" and cfg.cloud_to_local and "LOCAL_LLM" not in attempted_tiers:
                target_tier = "LOCAL_LLM"
                continue
            else:
                break

        # Check provider configuration readiness (Part W)
        if not _is_provider_ready(target_tier):
            logger.info(f"Tier {target_tier} provider unconfigured/misconfigured; skipping execution attempt.")
            reason_code = OrchestrationReason.CLOUD_PROVIDER_AUTH_ERROR.value
            attempts.append(TierAttempt(
                attempt_number=att_num,
                tier=target_tier,
                provider="gemini",
                model=None,
                execution_status="SKIPPED",
                validation_status="NOT_EXECUTED",
                reason=reason_code,
                latency_ms=0.0,
            ))
            if target_tier == "CLOUD_LLM" and cfg.cloud_to_local and "LOCAL_LLM" not in attempted_tiers:
                target_tier = "LOCAL_LLM"
                continue
            else:
                break

        # Execute Tier
        t_start = time.perf_counter()
        res = await _execute_tier(target_tier)
        t_lat = round((time.perf_counter() - t_start) * 1000, 2)

        val_status = res.validation_result.get("validation_status") if res.validation_result else None
        retry_cnt = res.metrics.get("retry_count", 0)
        fb_used = res.metrics.get("provider_fallback_used", False)

        # Check for Secret Shielding Failure during tier execution
        if "SECRET_VALIDATION_FAILED" in str(res.fallback_reason or ""):
            attempts.append(TierAttempt(
                attempt_number=att_num,
                tier=target_tier,
                provider=res.provider,
                model=res.model,
                execution_status=res.status,
                validation_status=val_status,
                reason=OrchestrationReason.SECRET_VALIDATION_FAILED.value,
                latency_ms=t_lat,
                error=res.fallback_reason,
            ))
            logger.error(f"Secret validation failed during {target_tier}; halting all generative cascades.")
            accepted_result = res
            accepted_reason = OrchestrationReason.SECRET_VALIDATION_FAILED.value
            target_tier = "RULE_BASED"
            break

        # Check for Stale Evidence or Context during tier execution (Part V)
        if "EVIDENCE_STALE" in str(res.fallback_reason or "") or "CONTEXT_STALE" in str(res.fallback_reason or ""):
            stale_code = (
                OrchestrationReason.EVIDENCE_STALE.value
                if "EVIDENCE_STALE" in str(res.fallback_reason or "")
                else OrchestrationReason.CONTEXT_STALE.value
            )
            attempts.append(TierAttempt(
                attempt_number=att_num,
                tier=target_tier,
                provider=res.provider,
                model=res.model,
                execution_status=res.status,
                validation_status=val_status,
                reason=stale_code,
                latency_ms=t_lat,
                error=res.fallback_reason,
            ))
            logger.error(f"Stale evidence/context detected during {target_tier}; halting all generative cascades.")
            accepted_result = res
            accepted_reason = stale_code
            target_tier = "RULE_BASED"
            break

        # Evaluate Validation Quality (Parts F, G)
        is_success = (res.status in ("SUCCESS", "SUCCESS_WITH_UNSUPPORTED_CLAIMS"))
        is_valid = (val_status in (ValidationStatus.VALID.value, ValidationStatus.CORRECTED.value))
        is_unsupported = (val_status == ValidationStatus.UNSUPPORTED.value)

        if is_success and is_valid:
            # VALID or CORRECTED generative analysis accepted (Parts F, Q)
            attempt_reason = OrchestrationReason.ACCEPTED.value
            attempts.append(TierAttempt(
                attempt_number=att_num,
                tier=target_tier,
                provider=res.provider,
                model=res.model,
                execution_status=res.status,
                validation_status=val_status,
                reason=attempt_reason,
                latency_ms=t_lat,
                provider_fallback_used=fb_used,
                retry_count=retry_cnt,
                raw_model_analysis=res.raw_model_analysis,
                validation_result=res.validation_result,
            ))
            accepted_result = res
            if target_tier == initial_tier:
                accepted_reason = (
                    OrchestrationReason.INITIAL_LOCAL_ACCEPTED.value
                    if target_tier == "LOCAL_LLM"
                    else OrchestrationReason.INITIAL_CLOUD_ACCEPTED.value
                )
            else:
                accepted_reason = (
                    OrchestrationReason.LOCAL_ESCALATED_CLOUD_ACCEPTED.value
                    if target_tier == "CLOUD_LLM"
                    else OrchestrationReason.CLOUD_DEESCALATED_LOCAL_ACCEPTED.value
                )
            break

        elif is_unsupported:
            # Evaluate deterministic usefulness policy (Part G)
            usable = is_validated_output_usable(res.validation_result or {})
            if usable and cfg.unsupported_policy == "ACCEPT_IF_USABLE":
                attempt_reason = OrchestrationReason.ACCEPTED_WITH_UNSUPPORTED_CLAIMS.value
                attempts.append(TierAttempt(
                    attempt_number=att_num,
                    tier=target_tier,
                    provider=res.provider,
                    model=res.model,
                    execution_status=res.status,
                    validation_status=val_status,
                    reason=attempt_reason,
                    latency_ms=t_lat,
                    provider_fallback_used=fb_used,
                    retry_count=retry_cnt,
                    raw_model_analysis=res.raw_model_analysis,
                    validation_result=res.validation_result,
                ))
                accepted_result = res
                accepted_reason = (
                    "LOCAL_ACCEPTED_WITH_UNSUPPORTED_CLAIMS"
                    if target_tier == "LOCAL_LLM"
                    else "CLOUD_ACCEPTED_WITH_UNSUPPORTED_CLAIMS"
                )
                break
            else:
                # Unusable unsupported claims trigger alternate tier if eligible
                attempt_reason = (
                    OrchestrationReason.LOCAL_OUTPUT_UNUSABLE.value
                    if target_tier == "LOCAL_LLM"
                    else OrchestrationReason.CLOUD_OUTPUT_UNUSABLE.value
                )
                attempts.append(TierAttempt(
                    attempt_number=att_num,
                    tier=target_tier,
                    provider=res.provider,
                    model=res.model,
                    execution_status="FALLBACK_RULE_BASED",
                    validation_status=val_status,
                    reason=attempt_reason,
                    latency_ms=t_lat,
                    provider_fallback_used=fb_used,
                    retry_count=retry_cnt,
                    raw_model_analysis=res.raw_model_analysis,
                    validation_result=res.validation_result,
                    error=res.fallback_reason,
                ))

        else:
            # Rejection or execution failure
            attempt_reason = classify_tier_failure_reason(target_tier, res)
            attempts.append(TierAttempt(
                attempt_number=att_num,
                tier=target_tier,
                provider=res.provider,
                model=res.model,
                execution_status=res.status,
                validation_status=val_status,
                reason=attempt_reason,
                latency_ms=t_lat,
                provider_fallback_used=fb_used,
                retry_count=retry_cnt,
                raw_model_analysis=res.raw_model_analysis,
                validation_result=res.validation_result,
                error=res.fallback_reason,
            ))

        # Determine Next Tier according to DAG Policy (Part E, R, S)
        if target_tier == "LOCAL_LLM":
            if cfg.local_to_cloud and "CLOUD_LLM" not in attempted_tiers and generative_attempts < cfg.max_generative_tiers:
                target_tier = "CLOUD_LLM"
            else:
                break
        elif target_tier == "CLOUD_LLM":
            if cfg.cloud_to_local and "LOCAL_LLM" not in attempted_tiers and generative_attempts < cfg.max_generative_tiers:
                target_tier = "LOCAL_LLM"
            else:
                break

    # 3. TERMINAL FALLBACK DETERMINATION (Parts E, T)
    if accepted_result and accepted_result.status in ("SUCCESS", "SUCCESS_WITH_UNSUPPORTED_CLAIMS"):
        final_tier = accepted_result.executed_tier or target_tier
        final_provider = accepted_result.provider
        final_status = (
            "SUCCESS_WITH_UNSUPPORTED_CLAIMS"
            if accepted_reason in ("LOCAL_ACCEPTED_WITH_UNSUPPORTED_CLAIMS", "CLOUD_ACCEPTED_WITH_UNSUPPORTED_CLAIMS")
            else accepted_result.status
        )
        final_analysis = accepted_result.validated_analysis or accepted_result.analysis
        final_raw = accepted_result.raw_model_analysis
        orch_reason = accepted_reason or OrchestrationReason.ACCEPTED.value
        fallback_reason = None
    else:
        # All generative options failed or exhausted -> Terminal Rule Fallback
        t_start = time.perf_counter()
        terminal_rule_res = await _execute_tier("RULE_BASED")
        t_lat = round((time.perf_counter() - t_start) * 1000, 2)

        final_tier = "RULE_BASED"
        final_provider = "rule_engine"
        final_status = "FALLBACK_RULE_BASED"
        final_analysis = terminal_rule_res.validated_analysis or terminal_rule_res.analysis
        final_raw = attempts[-1].raw_model_analysis if attempts else None

        if accepted_reason == OrchestrationReason.SECRET_VALIDATION_FAILED.value:
            orch_reason = OrchestrationReason.SECRET_VALIDATION_FAILED.value
            fallback_reason = "Secret shielding validation failed on evidence view"
        else:
            orch_reason = OrchestrationReason.ALL_GENERATIVE_TIERS_EXHAUSTED.value
            fallback_reason = (
                f"Generative analysis failed across attempted tiers ({', '.join(attempted_tiers)}); "
                f"fell back to deterministic rule analysis."
            )

        attempts.append(TierAttempt(
            attempt_number=len(attempts) + 1,
            tier="RULE_BASED",
            provider="rule_engine",
            model="rule_engine",
            execution_status="FALLBACK_RULE_BASED",
            validation_status=(terminal_rule_res.validation_result or {}).get("validation_status"),
            reason=orch_reason,
            latency_ms=t_lat,
            validation_result=terminal_rule_res.validation_result,
        ))

    total_latency_ms = round((time.perf_counter() - start_total_time) * 1000, 2)

    # 4. RESEARCH METRICS ENVELOPE (Part AB)
    per_attempt_latency = [a.latency_ms for a in attempts]
    validation_statuses = [a.validation_status or "NOT_EXECUTED" for a in attempts]
    failure_reasons = [a.reason for a in attempts if a.reason not in (OrchestrationReason.ACCEPTED.value, OrchestrationReason.ACCEPTED_WITH_UNSUPPORTED_CLAIMS.value)]
    provider_models = [a.model or "none" for a in attempts]
    provider_fb_flags = [a.provider_fallback_used for a in attempts]

    escalation_used = (initial_tier == "LOCAL_LLM" and final_tier == "CLOUD_LLM")
    deescalation_used = (initial_tier == "CLOUD_LLM" and final_tier == "LOCAL_LLM")
    rule_fallback_used = (final_tier == "RULE_BASED" and initial_tier != "RULE_BASED")

    metrics = {
        "orchestration_version": cfg.orchestration_version,
        "initial_tier": initial_tier,
        "final_tier": final_tier,
        "tier_changed": (initial_tier != final_tier),
        "attempt_count": len(attempts),
        "generative_attempt_count": generative_attempts,
        "local_attempted": ("LOCAL_LLM" in attempted_tiers),
        "cloud_attempted": ("CLOUD_LLM" in attempted_tiers),
        "rule_fallback_used": rule_fallback_used,
        "escalation_used": escalation_used,
        "deescalation_used": deescalation_used,
        "total_orchestration_latency_ms": total_latency_ms,
        "per_attempt_latency": per_attempt_latency,
        "validation_statuses": validation_statuses,
        "failure_reason_codes": failure_reasons,
        "provider_models": provider_models,
        "provider_fallback_usage": provider_fb_flags,
        "forensic_evidence_hash": forensic_hash,
        "analysis_context_hash": context_hash,
        "bcs": analysis_context.behavioral_complexity.behavioral_complexity_score,
        "bcs_version": analysis_context.behavioral_complexity.scoring_version,
        "routing_version": analysis_context.routing.routing_version,
    }

    return OrchestrationResult(
        orchestration_version=cfg.orchestration_version,
        session_id=session_id,
        initial_tier=initial_tier,
        final_tier=final_tier,
        final_provider=final_provider,
        final_status=final_status,
        final_analysis_source=final_tier,
        orchestration_reason=orch_reason,
        attempts=attempts,
        validated_analysis=final_analysis,
        forensic_evidence_hash=forensic_hash,
        analysis_context_hash=context_hash,
        routing_decision=routing_dict,
        metrics=metrics,
        raw_model_analysis=final_raw,
        fallback_reason=fallback_reason,
    )
