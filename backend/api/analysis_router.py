"""
Hierarchical Analysis Router (HAR) — CloudDecept Patent Research Module

Deterministic decision layer for routing honeypot sessions to the appropriate
analytical tier based on Behavioral Complexity Score (BCS v1.1).

Terminology & Separation of Concerns:
- Threat Severity: Estimated security risk and impact.
- Skill Level: Attacker capability assessment based on execution sophistication.
- BCS (Behavioral Complexity Score): Complexity of observed session behavior and analytical reasoning required.
  Descriptive bands (LOW, MODERATE, HIGH, VERY HIGH) describe behavioral/analytical complexity, NOT forensic severity.
- HAR (Hierarchical Analysis Router): Deterministic selection of analytical tier based on BCS research thresholds.

Analysis Tiers (Generic):
- RULE_BASED: Deterministic pattern & signature analysis
- LOCAL_LLM: Local generative model (e.g. Ollama provider)
- CLOUD_LLM: Cloud generative model (e.g. Gemini provider)

Configurable Research Thresholds:
- ANALYSIS_LOCAL_LLM_MIN_BCS (default: 3.50)
- ANALYSIS_CLOUD_LLM_MIN_BCS (default: 7.50)
(ANALYSIS_RULE_MAX_BCS is supported as a documented deprecated alias for ANALYSIS_LOCAL_LLM_MIN_BCS)

Routing Logic:
- BCS < LOCAL_LLM_MIN_BCS -> RULE_BASED
- LOCAL_LLM_MIN_BCS <= BCS < CLOUD_LLM_MIN_BCS -> LOCAL_LLM
- BCS >= CLOUD_LLM_MIN_BCS -> CLOUD_LLM

Validation:
0 <= LOCAL_LLM_MIN_BCS < CLOUD_LLM_MIN_BCS <= 10.0

Routing Version: har-v1
"""

import os
import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Any, Optional, Union

from backend.api.behavior_complexity import (
    BehavioralComplexityResult,
    SCORING_VERSION as BCS_SCORING_VERSION,
)


ROUTING_VERSION = "har-v1"

# =============================================================================
# DEFAULT CONFIGURATION & THRESHOLDS
# =============================================================================
DEFAULT_LOCAL_LLM_MIN_BCS: float = 3.50
DEFAULT_CLOUD_LLM_MIN_BCS: float = 7.50

DEFAULT_PROVIDER_RULE: str = "rule_engine"
DEFAULT_PROVIDER_LOCAL: str = "ollama"
DEFAULT_PROVIDER_CLOUD: str = "gemini"


# =============================================================================
# CONFIGURATION LOADER & VALIDATOR
# =============================================================================

@dataclass(frozen=True)
class RouterThresholds:
    """Configurable routing thresholds with strict validation."""
    local_llm_min_bcs: float
    cloud_llm_min_bcs: float

    def to_dict(self) -> Dict[str, float]:
        return {
            "local_llm_min_bcs": round(self.local_llm_min_bcs, 2),
            "cloud_llm_min_bcs": round(self.cloud_llm_min_bcs, 2),
        }


def get_router_thresholds(
    local_min: Optional[float] = None,
    cloud_min: Optional[float] = None,
) -> RouterThresholds:
    """
    Load and validate routing thresholds.
    Accepts explicit overrides or loads from environment variables:
      - ANALYSIS_LOCAL_LLM_MIN_BCS (or deprecated alias ANALYSIS_RULE_MAX_BCS)
      - ANALYSIS_CLOUD_LLM_MIN_BCS (or alias ANALYSIS_CLOUD_MIN_BCS)
    Falls back to provisional research defaults (3.50 and 7.50).
    Raises ValueError on invalid configuration.
    """
    if local_min is None:
        env_local = os.getenv("ANALYSIS_LOCAL_LLM_MIN_BCS")
        if env_local is None:
            # Documented deprecated alias support
            env_local = os.getenv("ANALYSIS_RULE_MAX_BCS")
        local_min = float(env_local) if env_local is not None else DEFAULT_LOCAL_LLM_MIN_BCS

    if cloud_min is None:
        env_cloud = os.getenv("ANALYSIS_CLOUD_LLM_MIN_BCS")
        if env_cloud is None:
            # Documented alias support
            env_cloud = os.getenv("ANALYSIS_CLOUD_MIN_BCS")
        cloud_min = float(env_cloud) if env_cloud is not None else DEFAULT_CLOUD_LLM_MIN_BCS

    # Strict Validation: 0 <= local_min < cloud_min <= 10.0
    if not isinstance(local_min, (int, float)) or math.isnan(local_min) or math.isinf(local_min):
        raise ValueError(f"Invalid local_llm_min_bcs threshold: {local_min}")

    if not isinstance(cloud_min, (int, float)) or math.isnan(cloud_min) or math.isinf(cloud_min):
        raise ValueError(f"Invalid cloud_llm_min_bcs threshold: {cloud_min}")

    if local_min < 0.0 or local_min > 10.0:
        raise ValueError(f"local_llm_min_bcs must be between 0.0 and 10.0, got: {local_min}")

    if cloud_min < 0.0 or cloud_min > 10.0:
        raise ValueError(f"cloud_llm_min_bcs must be between 0.0 and 10.0, got: {cloud_min}")

    if local_min >= cloud_min:
        raise ValueError(
            f"Invalid threshold configuration: local_llm_min_bcs ({local_min}) must be strictly "
            f"less than cloud_llm_min_bcs ({cloud_min})"
        )

    return RouterThresholds(local_llm_min_bcs=float(local_min), cloud_llm_min_bcs=float(cloud_min))


# =============================================================================
# DATA STRUCTURES
# =============================================================================

@dataclass
class RoutingDecision:
    """Structured, reproducible, explainable analysis routing decision."""
    analysis_tier: str
    provider: str
    behavioral_complexity_score: float
    bcs_version: str
    routing_version: str
    thresholds: Dict[str, float]
    reason: List[str]
    dominant_factors: List[str]
    routed_at: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "analysis_tier": self.analysis_tier,
            "provider": self.provider,
            "behavioral_complexity_score": round(self.behavioral_complexity_score, 2),
            "bcs_version": self.bcs_version,
            "routing_version": self.routing_version,
            "thresholds": self.thresholds,
            "reason": self.reason,
            "dominant_factors": self.dominant_factors,
            "routed_at": self.routed_at,
        }


# =============================================================================
# ROUTING LOGIC
# =============================================================================

def _extract_dominant_factors(
    factors: Optional[Dict[str, Any]],
    limit: int = 3
) -> List[str]:
    """
    Identify the top dominant factors by normalized contribution score / max_score ratio.
    Deterministic, explainable factor ranking without recalculating hidden scores.
    """
    if not factors:
        return []

    ranked = []
    for k, v in factors.items():
        if isinstance(v, dict):
            s = float(v.get("score", 0.0))
            m = float(v.get("max_score", 1.0))
        elif hasattr(v, "score") and hasattr(v, "max_score"):
            s = float(v.score)
            m = float(v.max_score)
        else:
            continue

        if s > 0.0 and m > 0.0:
            ratio = s / m
            ranked.append((ratio, s, k))

    # Sort descending by ratio, then score
    ranked.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return [item[2] for item in ranked[:limit]]


def route_analysis(
    bcs: Union[float, BehavioralComplexityResult, Dict[str, Any]],
    bcs_version: Optional[str] = None,
    factors: Optional[Dict[str, Any]] = None,
    thresholds: Optional[RouterThresholds] = None,
    provider_override: Optional[str] = None,
) -> RoutingDecision:
    """
    Determine analysis tier based on Behavioral Complexity Score.

    Consumes the authoritative BCS without modification or recalculation.

    Tier selection:
    - BCS < local_llm_min_bcs -> RULE_BASED
    - local_llm_min_bcs <= BCS < cloud_llm_min_bcs -> LOCAL_LLM
    - BCS >= cloud_llm_min_bcs -> CLOUD_LLM

    Fails safely on invalid inputs.
    """
    # 1. Resolve BCS score and metadata
    raw_score: Optional[float] = None
    extracted_version = bcs_version or BCS_SCORING_VERSION
    extracted_factors = factors or {}

    if isinstance(bcs, BehavioralComplexityResult):
        raw_score = bcs.behavioral_complexity_score
        extracted_version = bcs.scoring_version
        extracted_factors = {k: v.to_dict() for k, v in bcs.factors.items()}
    elif isinstance(bcs, dict):
        raw_score = bcs.get("behavioral_complexity_score")
        extracted_version = bcs.get("scoring_version") or bcs.get("bcs_version") or extracted_version
        extracted_factors = bcs.get("factors") or bcs.get("complexity_factors") or extracted_factors
    elif isinstance(bcs, (int, float)):
        raw_score = float(bcs)

    # 2. Input Validation (Fail Safely)
    if raw_score is None:
        raise ValueError("Behavioral Complexity Score (BCS) cannot be None")

    if not isinstance(raw_score, (int, float)) or math.isnan(raw_score) or math.isinf(raw_score):
        raise ValueError(f"Invalid BCS score value: {raw_score}")

    if raw_score < 0.0 or raw_score > 10.0:
        raise ValueError(f"BCS must be between 0.0 and 10.0, got: {raw_score}")

    score = round(float(raw_score), 2)

    # 3. Resolve Thresholds
    thresholds = thresholds or get_router_thresholds()

    # 4. Extract dominant factors
    dominant_factors = _extract_dominant_factors(extracted_factors)

    # 5. Evaluate Analytical Tier with Factual, Deterministic Reasoning
    reasons: List[str] = []

    if score < thresholds.local_llm_min_bcs:
        tier = "RULE_BASED"
        provider = provider_override or DEFAULT_PROVIDER_RULE
        reasons.append(
            f"Behavioral complexity ({score:.2f}) is below local-model threshold ({thresholds.local_llm_min_bcs:.2f})"
        )
        reasons.append("Deterministic rule evaluation provides sufficient analytical coverage")

    elif score < thresholds.cloud_llm_min_bcs:
        tier = "LOCAL_LLM"
        provider = provider_override or DEFAULT_PROVIDER_LOCAL
        reasons.append(
            f"Selected LOCAL_LLM because BCS {score:.2f} >= configured threshold {thresholds.local_llm_min_bcs:.2f}"
        )
        reasons.append(
            f"Behavioral complexity does not meet cloud escalation threshold ({thresholds.cloud_llm_min_bcs:.2f})"
        )
        if dominant_factors:
            formatted_factors = ", ".join(f.replace("_", " ") for f in dominant_factors)
            reasons.append(f"Primary complexity drivers: {formatted_factors}")

    else:
        tier = "CLOUD_LLM"
        provider = provider_override or DEFAULT_PROVIDER_CLOUD
        reasons.append(
            f"Selected CLOUD_LLM because BCS {score:.2f} >= configured threshold {thresholds.cloud_llm_min_bcs:.2f}"
        )
        reasons.append("Behavioral complexity meets the configured cloud-analysis escalation threshold")
        if dominant_factors:
            formatted_factors = ", ".join(f.replace("_", " ") for f in dominant_factors)
            reasons.append(f"Primary complexity drivers: {formatted_factors}")

    return RoutingDecision(
        analysis_tier=tier,
        provider=provider,
        behavioral_complexity_score=score,
        bcs_version=extracted_version,
        routing_version=ROUTING_VERSION,
        thresholds=thresholds.to_dict(),
        reason=reasons,
        dominant_factors=dominant_factors,
    )
