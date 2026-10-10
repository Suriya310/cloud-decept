"""
Dataset Pre-Flight Validator — Phase 9A.1 (Part E & D)
Validates evaluation dataset integrity, schema completeness, and runtime
forensic equivalence before experiments execute.

Guarantees:
- sample_id uniqueness
- Valid scenario classes and source types
- Canonical command and auth structures
- Zero discrepancy between stored expected forensics and frozen runtime logic:
  - command_count
  - BCS v1.1 calculation
  - BCS complexity level
  - HAR v1 initial routing tier
- Explicit Story A 7.99 invariant verification
- Returns PASS or BLOCKED_DATASET_MISMATCH
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))

from backend.api.behavior_complexity import compute_behavioral_complexity, SCORING_VERSION
from backend.api.analysis_router import route_analysis, ROUTING_VERSION

logger = logging.getLogger("experiments.phase9.preflight")

VALID_SCENARIO_CLASSES = {
    "AUTH_ONLY",
    "BASIC_RECON",
    "SYSTEM_DISCOVERY",
    "ACCOUNT_DISCOVERY",
    "NETWORK_DISCOVERY",
    "CREDENTIAL_PROBING",
    "CLOUD_DISCOVERY",
    "MULTI_STAGE_DISCOVERY",
}

VALID_SOURCE_TYPES = {
    "SYNTHETIC_CURATED",
    "HISTORICAL_SANITIZED",
}

VALID_LABEL_SOURCES = {
    "PREDEFINED_SYNTHETIC_SCENARIO",
    "HISTORICAL_MANUAL_REVIEW",
    "AMBIGUOUS",
}

AUTHORITATIVE_MITRE_TACTIC_MAP: Dict[str, str] = {
    "T1016": "Discovery",
    "T1018": "Discovery",
    "T1033": "Discovery",
    "T1049": "Discovery",
    "T1057": "Discovery",
    "T1082": "Discovery",
    "T1083": "Discovery",
    "T1087.001": "Discovery",
    "T1087.004": "Discovery",
    "T1526": "Discovery",
    "T1538": "Discovery",
    "T1059.009": "Execution",
    "T1550.001": "Lateral Movement",
    "T1003.008": "Credential Access",
    "T1110": "Credential Access",
    "T1110.001": "Credential Access",
    "T1110.004": "Credential Access",
    "T1552": "Credential Access",
    "T1552.001": "Credential Access",
    "T1552.003": "Credential Access",
    "T1552.005": "Credential Access",
    "T1078": "Defense Evasion",
    "T1078.001": "Defense Evasion",
    "T1053.003": "Persistence",
}


def build_canonical_mitre_list(tech_ids: List[str]) -> List[Dict[str, str]]:
    """Maps technique IDs to canonical MITRE records with authentic tactics."""
    return [
        {
            "technique_id": t,
            "name": f"Technique {t}",
            "tactic": AUTHORITATIVE_MITRE_TACTIC_MAP.get(t, "Discovery"),
        }
        for t in tech_ids
    ]


def validate_dataset_sample(
    sample: Dict[str, Any],
    seen_ids: set,
) -> List[str]:
    """Validates an individual dataset sample against schema and runtime invariants."""
    errors: List[str] = []
    sid = sample.get("sample_id", "")

    # 1. ID Check
    if not sid or not isinstance(sid, str):
        errors.append(f"Sample missing valid sample_id: {sid}")
    elif sid in seen_ids:
        errors.append(f"Duplicate sample_id detected: {sid}")
    seen_ids.add(sid)

    # 2. Source Type & Class
    stype = sample.get("source_type")
    if stype not in VALID_SOURCE_TYPES:
        errors.append(f"Sample {sid}: invalid source_type '{stype}'")

    sclass = sample.get("scenario_class")
    if sclass not in VALID_SCENARIO_CLASSES:
        errors.append(f"Sample {sid}: invalid scenario_class '{sclass}'")

    # 3. Commands Structure
    cmds = sample.get("commands")
    if not isinstance(cmds, list):
        errors.append(f"Sample {sid}: commands must be a list")
    else:
        for i, c in enumerate(cmds):
            if not isinstance(c, str) or not c.strip():
                errors.append(f"Sample {sid}: command at index {i} is invalid: {c!r}")

        expected_count = sample.get("command_count")
        if expected_count is not None and expected_count != len(cmds):
            errors.append(
                f"Sample {sid}: command_count mismatch (stored={expected_count}, actual={len(cmds)})"
            )

    # 4. Auth State
    auth = sample.get("auth", {})
    if not isinstance(auth, dict):
        errors.append(f"Sample {sid}: auth must be a dict")
    else:
        if "username" not in auth or "auth_outcome" not in auth:
            errors.append(f"Sample {sid}: auth missing username or auth_outcome")
        if auth.get("auth_outcome") not in ("accepted", "rejected"):
            errors.append(f"Sample {sid}: invalid auth_outcome '{auth.get('auth_outcome')}'")

    # 5. Session Metadata
    meta = sample.get("session_metadata", {})
    if not isinstance(meta, dict) or "duration_seconds" not in meta or "attacker_ip" not in meta:
        errors.append(f"Sample {sid}: session_metadata missing required fields")

    # 6. Runtime Re-computation & Equality Assertion (Part D)
    if not errors and isinstance(cmds, list) and isinstance(auth, dict) and isinstance(meta, dict):
        auth_rows = [{"username": auth["username"], "success": (auth.get("auth_outcome") == "accepted")}]
        known_techs = sample.get("known_mitre_techniques", [])
        mitre_list = build_canonical_mitre_list(known_techs)

        sess_data = {
            "session_id": sid,
            "duration_seconds": meta.get("duration_seconds", 30),
            "attacker_ip": meta.get("attacker_ip", "198.51.100.1"),
            "country": meta.get("country", "US"),
        }

        runtime_bcs_res = compute_behavioral_complexity(
            commands=cmds,
            auth_attempts=auth_rows,
            mitre_techniques=mitre_list,
            session_data=sess_data,
        )
        runtime_bcs = round(runtime_bcs_res.behavioral_complexity_score, 2)
        runtime_routing = route_analysis(bcs=runtime_bcs_res)

        stored_bcs = sample.get("bcs")
        if stored_bcs is not None and abs(float(stored_bcs) - runtime_bcs) > 0.01:
            errors.append(
                f"Sample {sid}: runtime BCS mismatch (stored={stored_bcs}, runtime={runtime_bcs})"
            )

        stored_level = sample.get("bcs_complexity_level")
        if stored_level and stored_level != runtime_bcs_res.complexity_level:
            errors.append(
                f"Sample {sid}: complexity level mismatch (stored={stored_level}, runtime={runtime_bcs_res.complexity_level})"
            )

        stored_tier = sample.get("har_initial_tier")
        if stored_tier and stored_tier != str(runtime_routing.analysis_tier):
            errors.append(
                f"Sample {sid}: HAR tier mismatch (stored={stored_tier}, runtime={runtime_routing.analysis_tier})"
            )

        # 7. Story A Special Invariants (Part B, C, D)
        if sid == "story-a-9707d005efc0":
            if runtime_bcs != 7.99:
                errors.append(f"Canonical Story A BCS invariant violation: runtime BCS={runtime_bcs} != 7.99")
            if stored_bcs != 7.99:
                errors.append(f"Canonical Story A BCS invariant violation: stored BCS={stored_bcs} != 7.99")
            if len(cmds) != 17:
                errors.append(f"Canonical Story A command count invariant violation: {len(cmds)} != 17")
            if "aws sts get-caller-identity" not in cmds:
                errors.append("Canonical Story A missing 'aws sts get-caller-identity'")
            if "aws ec2 describe-instances" not in cmds:
                errors.append("Canonical Story A missing 'aws ec2 describe-instances'")
            if runtime_routing.analysis_tier != "CLOUD_LLM":
                errors.append(f"Canonical Story A routing tier violation: {runtime_routing.analysis_tier} != CLOUD_LLM")

    return errors


def validate_evaluation_dataset(dataset_path: str) -> Dict[str, Any]:
    """
    Executes pre-flight validation over the entire dataset file.
    Returns structured validation report with status 'PASS' or 'BLOCKED_DATASET_MISMATCH'.
    """
    if not os.path.exists(dataset_path):
        return {
            "status": "BLOCKED_DATASET_MISMATCH",
            "dataset_path": dataset_path,
            "sample_count": 0,
            "errors": [f"Dataset file does not exist: {dataset_path}"],
            "class_distribution": {},
            "source_distribution": {},
        }

    with open(dataset_path, "r", encoding="utf-8") as f:
        try:
            samples = json.load(f)
        except Exception as e:
            return {
                "status": "BLOCKED_DATASET_MISMATCH",
                "dataset_path": dataset_path,
                "sample_count": 0,
                "errors": [f"Malformed JSON: {e}"],
                "class_distribution": {},
                "source_distribution": {},
            }

    if not isinstance(samples, list) or len(samples) == 0:
        return {
            "status": "BLOCKED_DATASET_MISMATCH",
            "dataset_path": dataset_path,
            "sample_count": len(samples) if isinstance(samples, list) else 0,
            "errors": ["Dataset must contain a non-empty list of samples"],
            "class_distribution": {},
            "source_distribution": {},
        }

    all_errors: List[str] = []
    seen_ids: set = set()
    class_dist: Dict[str, int] = {}
    source_dist: Dict[str, int] = {}

    for s in samples:
        c = s.get("scenario_class", "UNKNOWN")
        st = s.get("source_type", "UNKNOWN")
        class_dist[c] = class_dist.get(c, 0) + 1
        source_dist[st] = source_dist.get(st, 0) + 1

        s_errs = validate_dataset_sample(s, seen_ids)
        all_errors.extend(s_errs)

    status = "PASS" if len(all_errors) == 0 else "BLOCKED_DATASET_MISMATCH"

    return {
        "status": status,
        "dataset_path": dataset_path,
        "sample_count": len(samples),
        "errors": all_errors,
        "class_distribution": class_dist,
        "source_distribution": source_dist,
    }
