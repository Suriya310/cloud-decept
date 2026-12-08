"""
CloudDecept Phase 9A & 9A.1 - Controlled Evaluation Harness Test Suite
=====================================================================
Validates:
1. Evaluation Dataset determinism and SHA-256 integrity (cd-eval-v1 and cd-eval-v1.1)
2. Canonical Story A exact fixture equality, BCS == 7.99, and cloud commands (STS/EC2)
3. Dataset/runtime BCS equality & preflight validation (blocking on mismatch)
4. Class distribution balance (9 samples x 8 classes) & duplicate detection
5. Evaluation Mode isolation (RULE_ONLY executes zero LLM calls)
6. Forced-mode fallback accounting (primary execution failure vs safety fallback)
7. Metric calculations (MITRE precision/recall/F1, intent, latency, cloud reduction NOT_COMPUTED)
8. Optional cost behavior (None when unconfigured)
9. FOV ablation evaluator (RAW vs VALIDATED error prevention and rates)
10. Phase 9B Metric Specification schema validation
11. Result manifest hashing, model recording, and reproducibility
12. DDE policy evaluation dataset and evaluator (16/16 policy accuracy)
"""

import asyncio
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from experiments.phase9.harness.experiment_config import (
    EvaluationMode,
    ExperimentConfig,
)
from experiments.phase9.harness.metrics import (
    compute_mitre_metrics,
    normalize_intent,
    compute_intent_accuracy,
    compute_cloud_reduction,
    compute_latency_summary,
    calculate_token_cost,
)
from experiments.phase9.harness.fov_ablation import (
    evaluate_fov_ablation_sample,
    compute_ablation_aggregate,
)
from experiments.phase9.harness.evaluator import (
    evaluate_single_sample,
)
from experiments.phase9.harness.run_benchmark import (
    compute_file_sha256,
    execute_run,
)
from experiments.phase9.harness.dde_evaluator import (
    run_dde_evaluation_suite,
    load_dde_dataset,
)
from experiments.phase9.harness.preflight_validator import (
    validate_evaluation_dataset,
    AUTHORITATIVE_MITRE_TACTIC_MAP,
)


class TestDatasetIntegrity(unittest.TestCase):
    """Verifies cd-eval-v1 and cd-eval-v1.1 dataset and manifest integrity."""

    def setUp(self):
        self.base_dir = Path(__file__).resolve().parent.parent / "experiments" / "phase9" / "dataset"
        self.dataset_v1 = self.base_dir / "cd_eval_v1.json"
        self.manifest_v1 = self.base_dir / "manifest.json"
        self.dataset_v1_1 = self.base_dir / "cd_eval_v1_1.json"
        self.manifest_v1_1 = self.base_dir / "manifest_v1_1.json"

    def test_dataset_and_manifest_files_exist(self):
        self.assertTrue(self.dataset_v1.exists(), "cd_eval_v1.json must exist")
        self.assertTrue(self.manifest_v1.exists(), "manifest.json must exist")
        self.assertTrue(self.dataset_v1_1.exists(), "cd_eval_v1_1.json must exist")
        self.assertTrue(self.manifest_v1_1.exists(), "manifest_v1_1.json must exist")

    def test_dataset_v1_sha256_matches_manifest(self):
        with open(self.manifest_v1, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        expected_hash = manifest["dataset_hash"]
        self.assertEqual(
            expected_hash,
            "34812bb32f7eac3415573641d1f55795377ee692f31f1d958a608d2ff001402a",
        )
        computed_hash = compute_file_sha256(str(self.dataset_v1))
        self.assertEqual(computed_hash, expected_hash)

    def test_dataset_v1_1_sha256_matches_manifest(self):
        with open(self.manifest_v1_1, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        expected_hash = manifest["dataset_hash"]
        computed_hash = compute_file_sha256(str(self.dataset_v1_1))
        self.assertEqual(computed_hash, expected_hash)
        # Ensure new hash differs from flawed v1
        self.assertNotEqual(
            computed_hash,
            "34812bb32f7eac3415573641d1f55795377ee692f31f1d958a608d2ff001402a",
            "v1.1 hash must be distinct from v1",
        )

    def test_class_distribution_validation(self):
        """Verifies exactly 9 samples x 8 classes in cd-eval-v1.1."""
        with open(self.dataset_v1_1, "r", encoding="utf-8") as f:
            sessions = json.load(f)
        self.assertEqual(len(sessions), 72)

        expected_classes = [
            "AUTH_ONLY",
            "BASIC_RECON",
            "SYSTEM_DISCOVERY",
            "ACCOUNT_DISCOVERY",
            "NETWORK_DISCOVERY",
            "CREDENTIAL_PROBING",
            "CLOUD_DISCOVERY",
            "MULTI_STAGE_DISCOVERY",
        ]
        class_counts = {c: 0 for c in expected_classes}
        for s in sessions:
            c = s["scenario_class"]
            self.assertIn(c, class_counts)
            class_counts[c] += 1

        for c, count in class_counts.items():
            self.assertEqual(count, 9, f"Class {c} must have exactly 9 samples")

    def test_duplicate_detection(self):
        """Verifies zero duplicate sample IDs and zero duplicate command sequences outside empty auth."""
        with open(self.dataset_v1_1, "r", encoding="utf-8") as f:
            sessions = json.load(f)

        ids = [s["sample_id"] for s in sessions]
        self.assertEqual(len(ids), len(set(ids)), "Zero sample_id duplicates allowed")

        cmd_seqs = {}
        for s in sessions:
            seq = tuple(c.strip().lower() for c in s["commands"])
            if seq:  # Exclude empty commands (AUTH_ONLY)
                self.assertNotIn(seq, cmd_seqs, f"Duplicate non-empty command sequence found: {seq}")
                cmd_seqs[seq] = s["sample_id"]

    def test_story_a_exact_fixture_equality_and_bcs_799(self):
        """Verifies canonical Story A exact command equality and BCS == 7.99 invariant."""
        fixture_cmds = [
            "whoami", "id", "pwd", "uname -a", "cat /etc/os-release", "ls -la",
            "find /etc -maxdepth 1 -type f", "ip addr", "ip addr", "ip route",
            "ip route", "cat /etc/hosts", "cat /etc/passwd", "cat /etc/group",
            "aws sts get-caller-identity", "aws ec2 describe-instances", "exit"
        ]

        with open(self.dataset_v1_1, "r", encoding="utf-8") as f:
            sessions = json.load(f)

        story_a = next((s for s in sessions if s["sample_id"] == "story-a-9707d005efc0"), None)
        self.assertIsNotNone(story_a, "Story A must be present in dataset")

        self.assertEqual(story_a["commands"], fixture_cmds, "Story A commands must match fixture exactly")
        self.assertEqual(len(story_a["commands"]), 17)
        self.assertEqual(story_a["bcs"], 7.99, "Story A stored BCS must be exactly 7.99")
        self.assertEqual(story_a["bcs_complexity_level"], "HIGH")
        self.assertEqual(story_a["deterministic_severity"], "MEDIUM")
        self.assertEqual(story_a["har_initial_tier"], "CLOUD_LLM")

        # Must explicitly include STS and EC2 cloud commands
        self.assertIn("aws sts get-caller-identity", story_a["commands"])
        self.assertIn("aws ec2 describe-instances", story_a["commands"])


class TestPreflightValidator(unittest.TestCase):
    """Verifies dataset pre-flight validator catches mismatches and passes valid v1.1."""

    def setUp(self):
        self.base_dir = Path(__file__).resolve().parent.parent / "experiments" / "phase9" / "dataset"

    def test_preflight_blocks_flawed_v1(self):
        """cd-eval-v1 should be blocked due to BCS 7.79 vs 7.99 mismatch."""
        v1_path = str(self.base_dir / "cd_eval_v1.json")
        res = validate_evaluation_dataset(v1_path)
        self.assertEqual(res["status"], "BLOCKED_DATASET_MISMATCH")
        self.assertGreater(len(res["errors"]), 0)

    def test_preflight_passes_hardened_v1_1(self):
        """cd-eval-v1.1 must achieve 100% PASS on all pre-flight checks."""
        v1_1_path = str(self.base_dir / "cd_eval_v1_1.json")
        res = validate_evaluation_dataset(v1_1_path)
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(len(res["errors"]), 0)


class TestMetricCalculations(unittest.TestCase):
    """Verifies accuracy and edge cases of evaluation metrics."""

    def test_mitre_metrics_exact_match(self):
        pred = ["T1082", "T1033"]
        true = ["T1082", "T1033"]
        res = compute_mitre_metrics(pred, true)
        self.assertEqual(res["precision"], 1.0)
        self.assertEqual(res["recall"], 1.0)
        self.assertEqual(res["f1"], 1.0)
        self.assertEqual(res["true_positives"], 2)

    def test_mitre_metrics_partial_overlap(self):
        pred = ["T1082", "T1059.004"]
        true = ["T1082", "T1033"]
        res = compute_mitre_metrics(pred, true)
        self.assertEqual(res["true_positives"], 1)
        self.assertEqual(res["precision"], 0.5)
        self.assertEqual(res["recall"], 0.5)
        self.assertEqual(res["f1"], 0.5)

    def test_cloud_reduction_not_computed_without_denominator(self):
        """Without comparison baseline denominator, reduction must report NOT_COMPUTED (Part K)."""
        res_none = compute_cloud_reduction(hierarchical_cloud_calls=0, cloud_only_cloud_calls=None)
        self.assertEqual(res_none["cloud_call_reduction_percent"], "NOT_COMPUTED")

        res_zero = compute_cloud_reduction(hierarchical_cloud_calls=0, cloud_only_cloud_calls=0)
        self.assertEqual(res_zero["cloud_call_reduction_percent"], "NOT_COMPUTED")

        # Computed when valid denominator exists
        res_valid = compute_cloud_reduction(hierarchical_cloud_calls=2, cloud_only_cloud_calls=10)
        self.assertEqual(res_valid["cloud_call_reduction_percent"], 80.0)

    def test_calculate_token_cost_optional(self):
        """Cost must return NOT_COMPUTED when pricing rates or tokens are omitted (Part D)."""
        self.assertEqual(calculate_token_cost(1000, 500, None, None), "NOT_COMPUTED")
        self.assertEqual(calculate_token_cost(None, 500, 0.075, 0.30), "NOT_COMPUTED")
        self.assertEqual(calculate_token_cost(1000, None, 0.075, 0.30), "NOT_COMPUTED")
        cost = calculate_token_cost(1_000_000, 1_000_000, 0.075, 0.30)
        self.assertAlmostEqual(cost, 0.375, places=4)
        zero_cost = calculate_token_cost(0, 0, 0.075, 0.30)
        self.assertEqual(zero_cost, 0.0)

    def test_normalize_intent_and_accuracy(self):
        self.assertEqual(normalize_intent("auth_only"), "AUTH_ONLY")
        self.assertEqual(normalize_intent("cloud discovery via aws sts"), "CLOUD_DISCOVERY")
        self.assertEqual(normalize_intent("unknown noise"), "HUMAN_REVIEW")

        records = [
            {"expected_intent": "CLOUD_DISCOVERY", "actual_intent": "AWS IAM reconnaissance"},
            {"expected_intent": "AMBIGUOUS", "actual_intent": "anything"},  # Excluded
        ]
        summary = compute_intent_accuracy(records)
        self.assertEqual(summary["evaluable_samples"], 1)
        self.assertEqual(summary["ambiguous_excluded"], 1)
        self.assertEqual(summary["accuracy"], 1.0)


class TestForcedModeIsolationAndFallbackAccounting(unittest.TestCase):
    """Verifies mode isolation and primary vs fallback accounting (Part J)."""

    def setUp(self):
        self.sample = {
            "sample_id": "test-sample-iso",
            "scenario_class": "SYSTEM_DISCOVERY",
            "source_type": "SYNTHETIC_CURATED",
            "auth": {"username": "root", "auth_outcome": "accepted", "auth_method": "password", "shell_granted": True},
            "commands": ["uname -a", "cat /etc/os-release"],
            "command_count": 2,
            "bcs": 2.5,
            "bcs_complexity_level": "LOW",
            "deterministic_severity": "LOW",
            "har_initial_tier": "RULE_BASED",
            "expected_intent": "SYSTEM_DISCOVERY",
            "known_mitre_techniques": ["T1082"],
            "session_metadata": {
                "duration_seconds": 12,
                "attacker_ip": "192.0.2.1",
                "country": "US",
            },
        }

    def test_rule_only_mode_calls_zero_llms(self):
        config = ExperimentConfig(
            experiment_id="test-iso-rule",
            mode=EvaluationMode.RULE_ONLY,
            dataset_path="experiments/phase9/dataset/cd_eval_v1_1.json",
        )

        with patch("backend.api.llm_providers.ollama_provider.OllamaProvider.generate_json_sync") as mock_ollama, \
             patch("backend.api.llm_providers.gemini_provider.GeminiProvider.generate_json_sync") as mock_gemini:

            res = asyncio.run(evaluate_single_sample(self.sample, config))

            self.assertEqual(res["mode"], "RULE_ONLY")
            self.assertEqual(res["cto_final_tier"], "RULE_BASED")
            self.assertEqual(res["status"], "SUCCESS")
            self.assertEqual(res["provider_attempted"], "rule_engine")
            self.assertTrue(res["provider_execution_success"])
            self.assertFalse(res["fallback_used"])
            self.assertEqual(res["final_output_source"], "PRIMARY_PROVIDER")
            self.assertEqual(res["cloud_llm_call_count"], 0)
            self.assertEqual(res["local_llm_call_count"], 0)

            mock_ollama.assert_not_called()
            mock_gemini.assert_not_called()

    def test_forced_local_fallback_accounting(self):
        """When local LLM fails in LOCAL_ONLY, record failure and safety fallback (Part J)."""
        config = ExperimentConfig(
            experiment_id="test-iso-local-fail",
            mode=EvaluationMode.LOCAL_ONLY,
            dataset_path="experiments/phase9/dataset/cd_eval_v1_1.json",
        )

        with patch("backend.api.llm_providers.ollama_provider.OllamaProvider.generate_json_sync", side_effect=ConnectionError("Ollama unreachable")):
            res = asyncio.run(evaluate_single_sample(self.sample, config))

            self.assertEqual(res["mode"], "LOCAL_ONLY")
            self.assertEqual(res["status"], "FAILURE")
            self.assertEqual(res["provider_attempted"], "ollama")
            self.assertFalse(res["provider_execution_success"])
            self.assertTrue(res["fallback_used"])
            self.assertEqual(res["fallback_provider"], "rule_engine")
            self.assertEqual(res["final_output_source"], "SAFETY_FALLBACK")


class TestFOVAblationMetrics(unittest.TestCase):
    """Verifies FOV ablation evaluator correctly computes Part N metric rates."""

    def test_ablation_rates_and_quarantine(self):
        canonical_commands = ["id", "whoami"]
        canonical_mitre = ["T1033"]
        protected_facts = {"auth_outcome": "rejected"}

        raw_output = {
            "claims": [
                {"claim_type": "OBSERVATION", "statement": "Attacker checked identity", "evidence_refs": ["whoami"]},
                {"claim_type": "OBSERVATION", "statement": "Attacker listed buckets", "evidence_refs": ["aws s3 ls"]},
            ],
            "mitre_interpretation": ["T1033", "T1530"],
            "shell_granted": True,  # Contradiction
        }

        validated_output = {
            "claims": [
                {"claim_type": "OBSERVATION", "statement": "Attacker checked identity", "evidence_refs": ["whoami"]},
            ],
            "unsupported_claims": [
                {"claim_type": "OBSERVATION", "statement": "Attacker listed buckets", "reason": "UNSUPPORTED_OBSERVATION"},
            ],
            "mitre_interpretation": ["T1033"],
        }

        res = evaluate_fov_ablation_sample(
            raw_model_analysis=raw_output,
            validated_analysis=validated_output,
            validation_status="PARTIAL_VALID",
            canonical_commands=canonical_commands,
            canonical_mitre=canonical_mitre,
            protected_facts=protected_facts,
        )

        agg = compute_ablation_aggregate([res])
        self.assertEqual(agg["protected_fact_error_removal_rate"], 100.0)
        self.assertEqual(agg["unsupported_observation_quarantine_rate"], 100.0)
        self.assertEqual(agg["unobserved_mitre_removal_rate"], 100.0)
        self.assertEqual(agg["total_factual_error_containment_rate"], 100.0)


class TestMetricSpecAndManifest(unittest.TestCase):
    """Verifies Phase 9B metric spec and manifest structure."""

    def test_metric_spec_file_exists_and_valid(self):
        spec_path = Path(__file__).resolve().parent.parent / "experiments" / "phase9" / "configs" / "phase9b_metric_spec.json"
        self.assertTrue(spec_path.exists())
        with open(spec_path, "r", encoding="utf-8") as f:
            spec = json.load(f)
        self.assertEqual(spec["spec_version"], "phase9b-metric-spec-v1")
        self.assertIn("cloud_call_reduction", spec["metrics"])
        self.assertIn("pre_registered_exclusion_rules", spec)

    def test_manifest_contains_preflight_and_models(self):
        manifest_path = Path(__file__).resolve().parent.parent / "experiments" / "phase9" / "results" / "pilot-v1_1-rule_only_manifest.json"
        self.assertTrue(manifest_path.exists())
        with open(manifest_path, "r", encoding="utf-8") as f:
            m = json.load(f)
        self.assertEqual(m["dataset_preflight_status"], "PASS")
        self.assertEqual(m["dataset_version"], "cd-eval-v1.1")
        self.assertIn("metric_spec_hash", m)
        self.assertIn("model_availability_status", m)
        self.assertIn("label_provenance_summary", m)


class TestDDEEvaluator(unittest.TestCase):
    """Verifies DDE policy evaluation dataset and policy execution."""

    def test_dde_dataset_completeness(self):
        dataset = load_dde_dataset()
        self.assertEqual(len(dataset), 16)

    def test_dde_evaluation_suite_passes_all(self):
        results, agg = run_dde_evaluation_suite()
        self.assertEqual(agg["total_scenarios"], 16)
        self.assertEqual(agg["passed_scenarios"], 16)
        self.assertEqual(agg["failed_scenarios"], 0)
        self.assertEqual(agg["policy_accuracy_percent"], 100.0)

class TestPhase9B1Readiness(unittest.TestCase):
    """Regression tests for Phase 9B.1 provider readiness and benchmark semantics."""

    def test_classify_complexity_level_boundary_and_story_a(self):
        """Part A: Verify BCS 7.99 is HIGH and 8.01 is VERY HIGH."""
        from backend.api.behavior_complexity import classify_complexity_level
        self.assertEqual(classify_complexity_level(7.99), "HIGH")
        self.assertEqual(classify_complexity_level(8.00), "HIGH")
        self.assertEqual(classify_complexity_level(8.01), "VERY HIGH")
        self.assertEqual(classify_complexity_level(3.00), "LOW")
        self.assertEqual(classify_complexity_level(3.01), "MODERATE")
        self.assertEqual(classify_complexity_level(6.00), "MODERATE")
        self.assertEqual(classify_complexity_level(6.01), "HIGH")

    def test_story_a_canonical_mitre_fixture_equality(self):
        """Part B & C: Story A canonical 5 MITRE techniques in cd-eval-v1.1 match frozen architecture."""
        dataset_path = Path(__file__).resolve().parent.parent / "experiments" / "phase9" / "dataset" / "cd_eval_v1_1.json"
        with open(dataset_path, "r", encoding="utf-8") as f:
            samples = json.load(f)
        story_a = next((s for s in samples if s["sample_id"] == "story-a-9707d005efc0"), None)
        self.assertIsNotNone(story_a)
        expected_canonical_techs = ["T1550.001", "T1059.009", "T1087.001", "T1083", "T1526"]
        self.assertEqual(story_a["known_mitre_techniques"], expected_canonical_techs)
        self.assertEqual(len(story_a["commands"]), 17)
        self.assertEqual(story_a["bcs"], 7.99)
        self.assertEqual(story_a["bcs_complexity_level"], "HIGH")
        self.assertEqual(story_a["deterministic_severity"], "MEDIUM")
        self.assertEqual(story_a["har_initial_tier"], "CLOUD_LLM")

    def test_exact_architecture_versions(self):
        """Part N: Exact frozen architecture version constants."""
        from backend.api.behavior_complexity import SCORING_VERSION
        from backend.api.analysis_router import ROUTING_VERSION
        from backend.api.evidence_integrity import (
            EVIDENCE_SCHEMA_VERSION,
            ANALYSIS_CONTEXT_VERSION,
            ANALYSIS_EVIDENCE_VERSION,
        )
        from backend.api.forensic_output_validator import VALIDATION_VERSION
        from backend.api.cross_tier_orchestrator import ORCHESTRATION_VERSION
        from backend.api.deception_controller import DECEPTION_POLICY_VERSION

        self.assertEqual(SCORING_VERSION, "bcs-v1.1")
        self.assertEqual(ROUTING_VERSION, "har-v1")
        self.assertEqual(EVIDENCE_SCHEMA_VERSION, "cfe-v1.1")
        self.assertEqual(ANALYSIS_CONTEXT_VERSION, "acx-v1.1")
        self.assertEqual(ANALYSIS_EVIDENCE_VERSION, "aev-v1.1")
        self.assertEqual(VALIDATION_VERSION, "fov-v1.1")
        self.assertEqual(ORCHESTRATION_VERSION, "cto-v1")
        self.assertEqual(DECEPTION_POLICY_VERSION, "dde-v1")

    def test_provider_timeout_and_retry_policy_parity(self):
        """Part F & M: Verify default provider timeouts and retry policies."""
        from backend.api.llm_providers.ollama_provider import (
            DEFAULT_OLLAMA_TIMEOUT,
            DEFAULT_OLLAMA_MODEL,
        )
        from backend.api.llm_providers.gemini_provider import (
            DEFAULT_GEMINI_TIMEOUT,
            DEFAULT_GEMINI_MAX_RETRIES,
            DEFAULT_GEMINI_PRIMARY_MODEL,
            DEFAULT_GEMINI_FALLBACK_MODEL,
        )
        from backend.api.cross_tier_orchestrator import OrchestrationConfig

        self.assertEqual(DEFAULT_OLLAMA_TIMEOUT, 30.0)
        self.assertEqual(DEFAULT_OLLAMA_MODEL, "qwen2.5:1.5b")
        self.assertEqual(DEFAULT_GEMINI_TIMEOUT, 25.0)
        self.assertEqual(DEFAULT_GEMINI_MAX_RETRIES, 2)
        self.assertEqual(DEFAULT_GEMINI_PRIMARY_MODEL, "gemini-flash-latest")
        self.assertEqual(DEFAULT_GEMINI_FALLBACK_MODEL, "gemini-flash-lite-latest")

        cto_cfg = OrchestrationConfig()
        self.assertEqual(cto_cfg.max_generative_tiers, 2)
        self.assertTrue(cto_cfg.local_to_cloud)
        self.assertTrue(cto_cfg.cloud_to_local)

    def test_rule_only_pilot_provenance_recording(self):
        """Part E: Pilot result is labeled with 8 samples and pilot ID."""
        pilot_summary = Path(__file__).resolve().parent.parent / "experiments" / "phase9" / "results" / "pilot-v1_1-rule_only_summary.json"
        if pilot_summary.exists():
            with open(pilot_summary, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["experiment_id"], "pilot-v1_1-rule_only")
            self.assertEqual(data["total_samples"], 8)
            self.assertNotEqual(data["total_samples"], 72)


if __name__ == "__main__":
    unittest.main()
