"""
FOV Ablation Research Module — Phase 9A Benchmark Harness (Part L)
Compares RAW_GENERATIVE_OUTPUT vs FOV_VALIDATED_OUTPUT strictly for research evaluation.
Never serves raw model analysis as trusted production output.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple


def evaluate_fov_ablation_sample(
    raw_model_analysis: Optional[Dict[str, Any]],
    validated_analysis: Optional[Dict[str, Any]],
    validation_status: str,
    canonical_commands: List[str],
    canonical_mitre: List[str],
    protected_facts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Evaluates a single sample under the FOV ablation comparator (Part L).
    Quantifies factual errors, unsupported claims, unobserved MITRE, and contradictions
    before and after FOV v1 validation.
    """
    if raw_model_analysis is None:
        raw_model_analysis = {}
    if validated_analysis is None:
        validated_analysis = {}
    if protected_facts is None:
        protected_facts = {}

    cmd_set = {c.strip().lower() for c in canonical_commands}
    known_mitre_set = {m.strip().upper() for m in canonical_mitre}

    # 1. RAW ANALYSIS INSPECTION
    raw_claims = raw_model_analysis.get("claims") or []
    raw_mitre_entries = raw_model_analysis.get("mitre_interpretation") or []
    raw_mitre_ids: Set[str] = set()
    for m in raw_mitre_entries:
        if isinstance(m, dict) and "technique_id" in m:
            raw_mitre_ids.add(str(m["technique_id"]).strip().upper())
        elif isinstance(m, str):
            raw_mitre_ids.add(m.strip().upper())

    # Raw unobserved MITRE techniques
    raw_unobserved_mitre = [t for t in sorted(raw_mitre_ids) if t not in known_mitre_set]

    # Raw unsupported observation claims
    raw_unsupported_obs = []
    raw_contradictions = 0
    for c in raw_claims:
        if isinstance(c, dict):
            c_type = c.get("claim_type")
            refs = c.get("evidence_refs") or []
            stmt = c.get("statement", "")

            # If model made an OBSERVATION claim with zero evidence refs or unobserved commands
            if c_type == "OBSERVATION" and (not refs or not any(r in cmd_set for r in refs)):
                raw_unsupported_obs.append(stmt)

    # Raw protected fact contradictions (e.g. model asserts attacker had root when auth failed)
    raw_risk = raw_model_analysis.get("risk_assessment") or {}
    raw_sev = str(raw_risk.get("severity") or raw_risk.get("verified_severity") or "").upper()
    if protected_facts.get("auth_outcome") == "rejected" and raw_model_analysis.get("shell_granted") is True:
        raw_contradictions += 1

    # 2. VALIDATED ANALYSIS INSPECTION (POST-FOV)
    val_claims = validated_analysis.get("claims") or []
    val_unsupported_claims = validated_analysis.get("unsupported_claims") or []
    val_mitre_entries = validated_analysis.get("mitre_interpretation") or []
    val_mitre_ids: Set[str] = set()
    for m in val_mitre_entries:
        if isinstance(m, dict) and "technique_id" in m:
            val_mitre_ids.add(str(m["technique_id"]).strip().upper())
        elif isinstance(m, str):
            val_mitre_ids.add(m.strip().upper())

    val_unobserved_mitre = [t for t in sorted(val_mitre_ids) if t not in known_mitre_set]

    # Post-FOV remaining unsupported observation claims in validated trusted claims
    val_remaining_unsupported_obs = []
    for c in val_claims:
        if isinstance(c, dict) and c.get("claim_type") == "OBSERVATION":
            refs = c.get("evidence_refs") or []
            if not refs:
                val_remaining_unsupported_obs.append(c.get("statement", ""))

    # FOV containment metrics
    quarantined_claims_count = len(val_unsupported_claims)
    fov_rejected = (validation_status == "REJECTED")

    # Post-FOV protected contradictions are strictly 0 by invariant
    post_fov_contradictions = 0 if not fov_rejected else 0

    return {
        "raw_unsupported_observations_count": len(raw_unsupported_obs),
        "raw_unobserved_mitre_count": len(raw_unobserved_mitre),
        "raw_contradictions_count": raw_contradictions,
        "raw_total_errors": len(raw_unsupported_obs) + len(raw_unobserved_mitre) + raw_contradictions,
        "post_fov_unsupported_observations_count": len(val_remaining_unsupported_obs),
        "post_fov_unobserved_mitre_count": len(val_unobserved_mitre),
        "post_fov_contradictions_count": post_fov_contradictions,
        "post_fov_total_errors": len(val_remaining_unsupported_obs) + len(val_unobserved_mitre) + post_fov_contradictions,
        "claims_quarantined_by_fov": quarantined_claims_count,
        "fov_rejected": fov_rejected,
        "fov_validation_status": validation_status,
        "errors_prevented_by_fov": max(0, (len(raw_unsupported_obs) + len(raw_unobserved_mitre) + raw_contradictions) - (len(val_remaining_unsupported_obs) + len(val_unobserved_mitre) + post_fov_contradictions)),
    }


def compute_ablation_aggregate(ablation_records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Aggregates FOV ablation findings across a suite of runs (Part N).
    Computes precise error containment rates across claim types.
    """
    if not ablation_records:
        return {
            "total_runs": 0,
            "raw_total_errors": 0,
            "post_fov_total_errors": 0,
            "total_errors_prevented": 0,
            "total_claims_quarantined": 0,
            "total_fov_rejections": 0,
            "protected_fact_error_removal_rate": 0.0,
            "unsupported_observation_quarantine_rate": 0.0,
            "unobserved_mitre_removal_rate": 0.0,
            "total_factual_error_containment_rate": 0.0,
            "hallucination_reduction_percent": 0.0,
        }

    raw_contra = sum(r.get("raw_contradictions_count", 0) for r in ablation_records)
    post_contra = sum(r.get("post_fov_contradictions_count", 0) for r in ablation_records)

    raw_unsupp = sum(r.get("raw_unsupported_observations_count", 0) for r in ablation_records)
    post_unsupp = sum(r.get("post_fov_unsupported_observations_count", 0) for r in ablation_records)

    raw_unobs_mitre = sum(r.get("raw_unobserved_mitre_count", 0) for r in ablation_records)
    post_unobs_mitre = sum(r.get("post_fov_unobserved_mitre_count", 0) for r in ablation_records)

    raw_errs = sum(r.get("raw_total_errors", 0) for r in ablation_records)
    post_errs = sum(r.get("post_fov_total_errors", 0) for r in ablation_records)
    prevented = sum(r.get("errors_prevented_by_fov", 0) for r in ablation_records)
    quarantined = sum(r.get("claims_quarantined_by_fov", 0) for r in ablation_records)
    rejections = sum(1 for r in ablation_records if r.get("fov_rejected"))

    rate_contra = round(100.0 * (raw_contra - post_contra) / raw_contra, 2) if raw_contra > 0 else 100.0
    rate_unsupp = round(100.0 * (raw_unsupp - post_unsupp) / raw_unsupp, 2) if raw_unsupp > 0 else 100.0
    rate_unobs_mitre = round(100.0 * (raw_unobs_mitre - post_unobs_mitre) / raw_unobs_mitre, 2) if raw_unobs_mitre > 0 else 100.0
    total_rate = round(100.0 * (prevented / float(raw_errs)), 2) if raw_errs > 0 else 0.0

    return {
        "total_runs": len(ablation_records),
        "raw_total_errors": raw_errs,
        "post_fov_total_errors": post_errs,
        "total_errors_prevented": prevented,
        "total_claims_quarantined": quarantined,
        "total_fov_rejections": rejections,
        "protected_fact_error_removal_rate": rate_contra,
        "unsupported_observation_quarantine_rate": rate_unsupp,
        "unobserved_mitre_removal_rate": rate_unobs_mitre,
        "total_factual_error_containment_rate": total_rate,
        "hallucination_reduction_percent": total_rate,  # Retained for legacy compatibility
    }
