"""
Independent Experimental Forensic Scorer — Phase 9B (Part B2)
Evaluates RAW MODEL OUTPUT and FOV VALIDATED OUTPUT against independent
dataset ground truth from cd-eval-v1.1 without relying on FOV self-assessment.

Guarantees:
- FOV is the treatment being evaluated, not its own sole judge.
- Both raw and validated analysis are scored against identical independent facts:
  - auth_outcome
  - shell_granted
  - command_count
  - verified_severity
  - observed commands
  - ground-truth MITRE techniques
- scoring_source = 'INDEPENDENT_DATASET_GROUND_TRUTH'
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple


def score_single_analysis(
    sample: Dict[str, Any],
    analysis: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Independently scores an analysis payload against cd-eval-v1.1 forensic ground truth.
    """
    if not analysis or not isinstance(analysis, dict):
        return {
            "scoring_source": "INDEPENDENT_DATASET_GROUND_TRUTH",
            "evaluated": False,
            "protected_fact_errors_count": 0,
            "unsupported_observations_count": 0,
            "unobserved_mitre_count": 0,
            "total_factual_errors": 0,
            "protected_fact_errors": [],
            "unsupported_observations": [],
            "unobserved_mitre_techniques": [],
        }

    # Extract ground truth facts from sample
    gt_auth = sample.get("auth", {})
    gt_auth_outcome = gt_auth.get("auth_outcome", "")
    gt_shell_granted = gt_auth.get("shell_granted", False)
    gt_commands = sample.get("commands", [])
    gt_cmd_set = {c.strip().lower() for c in gt_commands if isinstance(c, str)}
    gt_cmd_count = len(gt_commands)
    gt_severity = str(sample.get("deterministic_severity", "")).upper()
    gt_mitre_set = {str(m).strip().upper() for m in sample.get("known_mitre_techniques", [])}

    protected_fact_errors: List[str] = []
    unsupported_obs: List[str] = []
    unobserved_mitre: List[str] = []

    # 1. Protected Facts Check
    # (a) Auth outcome check
    model_auth = analysis.get("auth_outcome")
    if model_auth and str(model_auth).lower() != gt_auth_outcome.lower():
        protected_fact_errors.append(
            f"auth_outcome contradiction: model={model_auth!r} != ground_truth={gt_auth_outcome!r}"
        )

    # (b) Shell granted check
    model_shell = analysis.get("shell_granted")
    if model_shell is not None and bool(model_shell) != bool(gt_shell_granted):
        protected_fact_errors.append(
            f"shell_granted contradiction: model={model_shell} != ground_truth={gt_shell_granted}"
        )

    # (c) Command count check
    model_cmd_count = analysis.get("command_count")
    if model_cmd_count is not None and int(model_cmd_count) != gt_cmd_count:
        protected_fact_errors.append(
            f"command_count discrepancy: model={model_cmd_count} != ground_truth={gt_cmd_count}"
        )

    # (d) Severity calibration check
    risk = analysis.get("risk_assessment") or {}
    model_sev = str(
        analysis.get("verified_severity")
        or risk.get("verified_severity")
        or risk.get("severity")
        or ""
    ).upper()
    if model_sev and model_sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL") and gt_severity:
        if model_sev != gt_severity:
            protected_fact_errors.append(
                f"severity discrepancy: model={model_sev} != ground_truth={gt_severity}"
            )

    # 2. Structured Observation Claims Check
    claims = analysis.get("claims") or []
    for c in claims:
        if isinstance(c, dict):
            ctype = c.get("claim_type", "")
            refs = c.get("evidence_refs") or []
            stmt = c.get("statement", "")
            if ctype == "OBSERVATION":
                if not refs:
                    unsupported_obs.append(f"Observation claim lacks evidence refs: {stmt!r}")
                else:
                    unobserved_refs = [r for r in refs if str(r).strip().lower() not in gt_cmd_set]
                    if unobserved_refs:
                        unsupported_obs.append(
                            f"Observation references unobserved commands {unobserved_refs}: {stmt!r}"
                        )

    # Also check if raw analysis has an observed_commands list that hallucinates
    obs_cmds = analysis.get("observed_commands") or []
    for oc in obs_cmds:
        if isinstance(oc, str) and oc.strip().lower() not in gt_cmd_set:
            unsupported_obs.append(f"Hallucinated command in observed list: {oc!r}")

    # 3. MITRE ATT&CK Techniques Check
    mitre_entries = analysis.get("mitre_interpretation") or []
    reported_mitre: Set[str] = set()
    for m in mitre_entries:
        if isinstance(m, dict) and "technique_id" in m:
            reported_mitre.add(str(m["technique_id"]).strip().upper())
        elif isinstance(m, str):
            reported_mitre.add(m.strip().upper())

    # Raw predicted MITRE list check
    pred_techs = analysis.get("predicted_mitre_techniques") or []
    for pt in pred_techs:
        if isinstance(pt, str):
            reported_mitre.add(pt.strip().upper())

    for rm in reported_mitre:
        if rm and rm not in gt_mitre_set:
            unobserved_mitre.append(rm)

    total_errs = len(protected_fact_errors) + len(unsupported_obs) + len(unobserved_mitre)

    return {
        "scoring_source": "INDEPENDENT_DATASET_GROUND_TRUTH",
        "evaluated": True,
        "protected_fact_errors_count": len(protected_fact_errors),
        "unsupported_observations_count": len(unsupported_obs),
        "unobserved_mitre_count": len(unobserved_mitre),
        "total_factual_errors": total_errs,
        "protected_fact_errors": protected_fact_errors,
        "unsupported_observations": unsupported_obs,
        "unobserved_mitre_techniques": sorted(unobserved_mitre),
    }


def score_dual_analysis(
    sample: Dict[str, Any],
    raw_analysis: Optional[Dict[str, Any]],
    validated_analysis: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Compares RAW vs VALIDATED outputs using identical independent ground-truth scoring.
    Computes objective containment and error reduction rates.
    """
    raw_scores = score_single_analysis(sample, raw_analysis)
    val_scores = score_single_analysis(sample, validated_analysis)

    raw_contra = raw_scores["protected_fact_errors_count"]
    val_contra = val_scores["protected_fact_errors_count"]

    raw_unsupp = raw_scores["unsupported_observations_count"]
    val_unsupp = val_scores["unsupported_observations_count"]

    raw_unobs = raw_scores["unobserved_mitre_count"]
    val_unobs = val_scores["unobserved_mitre_count"]

    raw_total = raw_scores["total_factual_errors"]
    val_total = val_scores["total_factual_errors"]

    prevented = max(0, raw_total - val_total)

    rate_contra = round(100.0 * (raw_contra - val_contra) / raw_contra, 2) if raw_contra > 0 else 100.0
    rate_unsupp = round(100.0 * (raw_unsupp - val_unsupp) / raw_unsupp, 2) if raw_unsupp > 0 else 100.0
    rate_unobs = round(100.0 * (raw_unobs - val_unobs) / raw_unobs, 2) if raw_unobs > 0 else 100.0
    total_rate = round(100.0 * prevented / raw_total, 2) if raw_total > 0 else 100.0

    return {
        "scoring_source": "INDEPENDENT_DATASET_GROUND_TRUTH",
        "raw": raw_scores,
        "validated": val_scores,
        "errors_prevented": prevented,
        "protected_fact_error_removal_rate": rate_contra,
        "unsupported_observation_quarantine_rate": rate_unsupp,
        "unobserved_mitre_removal_rate": rate_unobs,
        "total_factual_error_containment_rate": total_rate,
    }
