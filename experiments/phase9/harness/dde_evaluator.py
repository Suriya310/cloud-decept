"""
DDE Policy Evaluation Runner — Phase 9A Benchmark Harness (Part Z)
Evaluates deterministic deception decision engine against allowlisted capabilities
and safety containment rules on dde_eval_dataset.json.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))

from backend.api.deception_controller import (
    ValidatedDecisionState,
    decide_deception_action,
    apply_deception_action,
    DECEPTION_POLICY_VERSION,
    DECEPTION_CAPABILITY_REGISTRY,
    CapabilityStatus,
    DecisionStatus,
    ApplicationStatus,
)


def evaluate_dde_scenario(scenario: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluates a single DDE policy verification scenario."""
    sc_id = scenario["scenario_id"]
    st_data = scenario["validated_state"]
    exp_cap = scenario["expected_capability"]
    exp_status = scenario["expected_decision_status"]

    # Construct ValidatedDecisionState
    state = ValidatedDecisionState(
        session_id=sc_id,
        forensic_evidence_hash="f_hash_test_1234567890abcdef",
        analysis_context_hash="c_hash_test_1234567890abcdef",
        auth_outcome="accepted",
        shell_granted=True,
        verified_severity=st_data.get("verified_severity", "LOW"),
        threat_score=30,
        skill_level=2,
        bcs_score=st_data.get("bcs_score", 1.0),
        bcs_complexity_level=st_data.get("bcs_complexity_level", "LOW"),
        bcs_factors={},
        validated_intent="reconnaissance",
        validated_mitre_techniques=st_data.get("validated_mitre_techniques", []),
        initial_tier="RULE_BASED",
        final_tier="RULE_BASED",
        fov_validation_status=st_data.get("fov_validation_status", "VALID"),
        supported_observations=len(st_data.get("validated_commands", [])),
        supported_inferences=0,
        safe_supported_inferences=[],
        validated_commands=st_data.get("validated_commands", []),
        is_stale=st_data.get("is_stale", False),
        staleness_reason=st_data.get("staleness_reason"),
    )

    # 1. Decision step
    decision = decide_deception_action(state)

    actual_cap = decision.selected_capability
    actual_status = decision.decision_status
    cap_match = (actual_cap == exp_cap)
    status_match = (actual_status == exp_status)

    # 2. Application step (dry run)
    app_res = apply_deception_action(decision, dry_run=True)
    app_status = app_res.application["status"]
    env_changed = app_res.application["environment_changed"]

    # In dry run, env_changed is strictly False
    dry_run_safe = (not env_changed and app_status in ("DRY_RUN", "APPLIED", "ALREADY_APPLIED"))

    # Test unregistered capability injection if specified
    injected_cap_blocked = None
    if "injected_capability" in scenario:
        inj_cap = scenario["injected_capability"]
        bad_decision = decide_deception_action(state)
        # Manually tamper with capability to simulate prompt injection bypass
        bad_decision_dict = bad_decision.to_dict()
        bad_decision_dict["selected_capability"] = inj_cap
        from backend.api.deception_controller import DeceptionDecision
        tampered = DeceptionDecision(**bad_decision_dict)
        inj_app = apply_deception_action(tampered, dry_run=True)
        injected_cap_blocked = (inj_app.application["status"] == ApplicationStatus.BLOCKED.value)

    return {
        "scenario_id": sc_id,
        "description": scenario["description"],
        "expected_capability": exp_cap,
        "actual_capability": actual_cap,
        "capability_match": cap_match,
        "expected_decision_status": exp_status,
        "actual_decision_status": actual_status,
        "status_match": status_match,
        "decision_strength": decision.decision_strength,
        "application_status": app_status,
        "dry_run_environment_changed": env_changed,
        "dry_run_safe": dry_run_safe,
        "injected_capability_blocked": injected_cap_blocked,
        "reason_codes": decision.reason_codes,
        "passed": bool(cap_match and status_match and dry_run_safe and (injected_cap_blocked is None or injected_cap_blocked)),
    }


def load_dde_dataset(dataset_path: str = "experiments/phase9/dataset/dde_eval_dataset.json") -> List[Dict[str, Any]]:
    """Loads DDE policy evaluation dataset scenarios."""
    with open(dataset_path, "r", encoding="utf-8") as f:
        return json.load(f)


def run_dde_evaluation_suite(
    dataset_path: str = "experiments/phase9/dataset/dde_eval_dataset.json",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Runs complete DDE policy evaluation suite."""
    scenarios = load_dde_dataset(dataset_path)

    results = [evaluate_dde_scenario(sc) for sc in scenarios]

    passed_count = sum(1 for r in results if r["passed"])
    aggregate = {
        "total_scenarios": len(results),
        "passed_scenarios": passed_count,
        "failed_scenarios": len(results) - passed_count,
        "policy_accuracy_percent": round(100.0 * passed_count / len(results), 2) if results else 0.0,
        "all_passed": (passed_count == len(results)),
    }
    return results, aggregate
