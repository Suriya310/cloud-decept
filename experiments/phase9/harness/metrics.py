"""
Standardized Metrics Computation — Phase 9A Benchmark Harness
Provides objective, reproducible metric calculation for:
- MITRE ATT&CK precision, recall, F1 (Part N)
- Deterministic intent normalization & accuracy (Part O)
- Cloud-call reduction technical effect (Part P)
- Latency percentiles and distributions (Part Q)
- Token & cost accounting (Part R)
"""

from __future__ import annotations

import math
import statistics
from typing import Any, Dict, List, Optional, Set, Tuple


def compute_mitre_metrics(
    predicted_techniques: List[str],
    ground_truth_techniques: List[str],
) -> Dict[str, float]:
    """
    Computes precision, recall, and F1 score against canonical observed MITRE techniques (Part N).
    Normalizes IDs (strips whitespace, uppercase).
    """
    pred_set = {t.strip().upper() for t in predicted_techniques if t}
    gt_set = {t.strip().upper() for t in ground_truth_techniques if t}

    if not gt_set and not pred_set:
        return {"precision": 1.0, "recall": 1.0, "f1": 1.0, "true_positives": 0, "predicted_count": 0, "ground_truth_count": 0}

    if not gt_set:
        return {"precision": 0.0, "recall": 1.0, "f1": 0.0, "true_positives": 0, "predicted_count": len(pred_set), "ground_truth_count": 0}

    if not pred_set:
        return {"precision": 1.0, "recall": 0.0, "f1": 0.0, "true_positives": 0, "predicted_count": 0, "ground_truth_count": len(gt_set)}

    tp = len(pred_set.intersection(gt_set))
    precision = tp / len(pred_set) if pred_set else 0.0
    recall = tp / len(gt_set) if gt_set else 0.0

    if (precision + recall) > 0:
        f1 = 2.0 * (precision * recall) / (precision + recall)
    else:
        f1 = 0.0

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "true_positives": tp,
        "predicted_count": len(pred_set),
        "ground_truth_count": len(gt_set),
    }


# Deterministic mapping keywords for intent normalization (Part O)
INTENT_NORMALIZATION_RULES: List[Tuple[str, List[str]]] = [
    ("CLOUD_DISCOVERY", ["cloud", "aws", "azure", "gcp", "ec2", "sts", "s3", "iam", "imds", "metadata"]),
    ("CREDENTIAL_PROBING", ["credential", "password", "shadow", "id_rsa", "ssh key", "secret", "token", "hunting"]),
    ("NETWORK_DISCOVERY", ["network", "interface", "route", "port", "egress", "subnet", "ping", "socket"]),
    ("ACCOUNT_DISCOVERY", ["account", "user", "passwd", "sudo", "groups", "identity enumeration", "home directory"]),
    ("SYSTEM_DISCOVERY", ["system", "os discovery", "kernel", "cpu", "process", "package", "mount", "cron", "hardware"]),
    ("BASIC_RECON", ["basic recon", "minimal recon", "initial probe", "identity recon", "liveness", "whoami", "pwd"]),
    ("AUTH_ONLY", ["auth_only", "auth only", "authentication probe", "failed login", "brute force", "zero command", "credential stuffing"]),
    ("MULTI_STAGE_DISCOVERY", ["multi_stage", "multi-stage", "multi stage", "comprehensive", "ladder", "progression"]),
]


def normalize_intent(raw_intent: Optional[str]) -> str:
    """
    Deterministic rule-based intent normalization (Part O).
    Maps freeform intent prose into canonical taxonomy without invoking an external LLM.
    Returns 'HUMAN_REVIEW' if unresolvable.
    """
    if not raw_intent or not str(raw_intent).strip():
        return "HUMAN_REVIEW"

    text = str(raw_intent).lower().strip()

    # Exact matches first
    exact_map = {
        "auth_only": "AUTH_ONLY",
        "basic_recon": "BASIC_RECON",
        "system_discovery": "SYSTEM_DISCOVERY",
        "account_discovery": "ACCOUNT_DISCOVERY",
        "network_discovery": "NETWORK_DISCOVERY",
        "credential_probing": "CREDENTIAL_PROBING",
        "cloud_discovery": "CLOUD_DISCOVERY",
        "multi_stage_discovery": "MULTI_STAGE_DISCOVERY",
        "ambiguous": "AMBIGUOUS",
    }
    if text in exact_map:
        return exact_map[text]

    # Keyword match rules
    for canonical, keywords in INTENT_NORMALIZATION_RULES:
        if any(kw in text for kw in keywords):
            return canonical

    return "HUMAN_REVIEW"


def compute_intent_accuracy(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Evaluates intent correctness across evaluated samples (Part O).
    Excludes samples where expected_intent is 'AMBIGUOUS' from strict accuracy.
    """
    evaluable_count = 0
    correct_count = 0
    human_review_count = 0
    ambiguous_count = 0

    for rec in records:
        expected = rec.get("expected_intent")
        if expected == "AMBIGUOUS":
            ambiguous_count += 1
            continue

        evaluable_count += 1
        normalized_actual = rec.get("normalized_intent") or normalize_intent(rec.get("actual_intent"))

        if normalized_actual == "HUMAN_REVIEW":
            human_review_count += 1
        elif normalized_actual == expected:
            correct_count += 1

    accuracy = (correct_count / evaluable_count) if evaluable_count > 0 else 0.0

    return {
        "evaluable_samples": evaluable_count,
        "correct_matches": correct_count,
        "human_review_required": human_review_count,
        "ambiguous_excluded": ambiguous_count,
        "accuracy": round(accuracy, 4),
    }


def compute_cloud_reduction(
    hierarchical_cloud_calls: Optional[int],
    cloud_only_cloud_calls: Optional[int],
    local_substitutions: int = 0,
    rule_only_handlings: int = 0,
    cross_tier_escalations: int = 0,
) -> Dict[str, Any]:
    """
    Computes Cloud-Call Reduction metric (Part P & K & L).
    Formula: 100 * (1 - hierarchical_cloud_calls / cloud_only_cloud_calls)
    Returns 'NOT_COMPUTED' if comparative baseline denominator is missing or non-positive.
    """
    if cloud_only_cloud_calls is None or cloud_only_cloud_calls <= 0 or hierarchical_cloud_calls is None:
        reduction_val: Any = "NOT_COMPUTED"
    else:
        reduction_val = round(100.0 * (1.0 - (float(hierarchical_cloud_calls) / float(cloud_only_cloud_calls))), 2)

    return {
        "cloud_only_calls": cloud_only_cloud_calls if cloud_only_cloud_calls is not None else "NOT_COMPUTED",
        "hierarchical_cloud_calls": hierarchical_cloud_calls if hierarchical_cloud_calls is not None else 0,
        "cloud_call_reduction_percent": reduction_val,
        "local_substitution_count": local_substitutions,
        "rule_only_handling_count": rule_only_handlings,
        "cross_tier_escalation_count": cross_tier_escalations,
    }


def compute_latency_summary(latencies_ms: List[float]) -> Dict[str, float]:
    """
    Computes mean, median, p90, p95, min, max latency distribution (Part Q).
    """
    if not latencies_ms:
        return {"mean": 0.0, "median": 0.0, "p90": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0, "std_dev": 0.0, "sample_count": 0}

    s = sorted(latencies_ms)
    n = len(s)

    mean_val = statistics.mean(s)
    med_val = statistics.median(s)
    std_val = statistics.stdev(s) if n > 1 else 0.0

    # Percentiles
    idx_p90 = max(0, min(n - 1, int(math.ceil(0.90 * n)) - 1))
    idx_p95 = max(0, min(n - 1, int(math.ceil(0.95 * n)) - 1))

    return {
        "mean": round(mean_val, 2),
        "median": round(med_val, 2),
        "p90": round(s[idx_p90], 2),
        "p95": round(s[idx_p95], 2),
        "min": round(s[0], 2),
        "max": round(s[-1], 2),
        "std_dev": round(std_val, 2),
        "sample_count": n,
    }


def calculate_token_cost(
    prompt_tokens: Optional[int],
    completion_tokens: Optional[int],
    input_cost_per_1m: Optional[float] = None,
    output_cost_per_1m: Optional[float] = None,
) -> Any:
    """
    Calculates estimated cost if explicit pricing per million tokens is configured (Part R & Phase 9B.1 Part D).
    Returns 'NOT_COMPUTED' if rates are omitted or token counts are None.
    Numeric 0.0 is only returned if cost was actually computed and mathematically equals zero.
    """
    if input_cost_per_1m is None and output_cost_per_1m is None:
        return "NOT_COMPUTED"

    if prompt_tokens is None or completion_tokens is None:
        return "NOT_COMPUTED"

    in_rate = input_cost_per_1m or 0.0
    out_rate = output_cost_per_1m or 0.0

    cost = (prompt_tokens / 1_000_000.0) * in_rate + (completion_tokens / 1_000_000.0) * out_rate
    return round(cost, 6)

