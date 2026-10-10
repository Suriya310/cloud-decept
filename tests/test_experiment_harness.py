"""
CloudDecept Phase 9A - Controlled Evaluation Harness Test Suite
==============================================================
Validates:
1. Evaluation Dataset determinism and SHA-256 integrity (cd-eval-v1)
2. Canonical Story A inclusion and integrity in the corpus
3. Evaluation Mode isolation (RULE_ONLY executes zero LLM calls)
4. Metric calculations (MITRE precision/recall/F1, intent, latency, cloud reduction, tokens)
5. FOV ablation evaluator (RAW vs VALIDATED error prevention)
6. Result manifest hashing and reproducibility
7. DDE policy evaluation dataset and evaluator (16/16 policy accuracy)
"""

import asyncio
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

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


class TestDatasetIntegrity(unittest.TestCase):
    """Verifies cd-eval-v1 dataset and manifest integrity."""

    def setUp(self):
        self.base_dir = Path(__file__).resolve().parent.parent / "experiments" / "phase9" / "dataset"
        self.dataset_file = self.base_dir / "cd_eval_v1.json"
        self.manifest_file = self.base_dir / "manifest.json"

    def test_dataset_and_manifest_files_exist(self):
        self.assertTrue(self.dataset_file.exists(), "cd_eval_v1.json must exist")
        self.assertTrue(self.manifest_file.exists(), "manifest.json must exist")

    def test_dataset_sha256_matches_manifest(self):
        with open(self.manifest_file, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        expected_hash = manifest["dataset_hash"]
        self.assertEqual(
            expected_hash,
            "34812bb32f7eac3415573641d1f55795377ee692f31f1d958a608d2ff001402a",
            "Dataset manifest hash must match locked Phase 9A checksum",
        )

        computed_hash = compute_file_sha256(str(self.dataset_file))
        self.assertEqual(computed_hash, expected_hash, "Calculated dataset SHA-256 must match manifest")

    def test_dataset_composition_and_balance(self):
        with open(self.dataset_file, "r", encoding="utf-8") as f:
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

            # Check critical fields
            self.assertIn("sample_id", s)
            self.assertIn("commands", s)
            self.assertIn("auth", s)
            self.assertIn("bcs", s)
            self.assertIn("bcs_complexity_level", s)
            self.assertIn("deterministic_severity", s)
            self.assertIn("har_initial_tier", s)
            self.assertIn("expected_intent", s)
            self.assertIn("known_mitre_techniques", s)

        for c, count in class_counts.items():
            self.assertEqual(count, 9, f"Class {c} must have exactly 9 sessions")

    def test_canonical_story_a_session_integrity(self):
        with open(self.dataset_file, "r", encoding="utf-8") as f:
            sessions = json.load(f)

        story_a = next((s for s in sessions if s["sample_id"] == "story-a-9707d005efc0"), None)
        self.assertIsNotNone(story_a, "Canonical Story A session must be present")

        self.assertEqual(len(story_a["commands"]), 17, "Story A must have 17 executed commands")
        self.assertEqual(story_a["auth"]["auth_outcome"], "accepted")
        self.assertEqual(story_a["bcs_complexity_level"], "HIGH")
        self.assertEqual(story_a["deterministic_severity"], "MEDIUM")
        self.assertEqual(story_a["har_initial_tier"], "CLOUD_LLM")
        self.assertGreaterEqual(story_a["bcs"], 7.50, "Story A BCS score must route initially to CLOUD_LLM")

        # Crucial semantic invariant: zero AWS commands executed in Story A
        for cmd in story_a["commands"]:
            cmd_lower = cmd.lower()
            self.assertNotIn("aws s3", cmd_lower, "Story A must have zero aws s3 commands")
            self.assertNotIn("aws iam", cmd_lower, "Story A must have zero aws iam commands")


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

    def test_mitre_metrics_empty_predicted_and_true(self):
        # Both empty -> correct 1.0
        res = compute_mitre_metrics([], [])
        self.assertEqual(res["precision"], 1.0)
        self.assertEqual(res["recall"], 1.0)
        self.assertEqual(res["f1"], 1.0)

        # True non-empty, pred empty -> recall 0.0, precision 1.0 (no false alarms), f1 0.0
        res = compute_mitre_metrics([], ["T1082"])
        self.assertEqual(res["precision"], 1.0)
        self.assertEqual(res["recall"], 0.0)
        self.assertEqual(res["f1"], 0.0)

        # Pred non-empty, true empty -> precision 0.0, recall 1.0, f1 0.0
        res = compute_mitre_metrics(["T1082"], [])
        self.assertEqual(res["precision"], 0.0)
        self.assertEqual(res["recall"], 1.0)
        self.assertEqual(res["f1"], 0.0)

    def test_normalize_intent(self):
        self.assertEqual(normalize_intent("auth_only"), "AUTH_ONLY")
        self.assertEqual(normalize_intent("basic_recon"), "BASIC_RECON")
        self.assertEqual(normalize_intent("system_discovery"), "SYSTEM_DISCOVERY")
        self.assertEqual(normalize_intent("cloud discovery via aws sts"), "CLOUD_DISCOVERY")
        self.assertEqual(normalize_intent("credential hunting id_rsa"), "CREDENTIAL_PROBING")
        self.assertEqual(normalize_intent("network socket scan"), "NETWORK_DISCOVERY")
        self.assertEqual(normalize_intent("completely unknown unstructured noise"), "HUMAN_REVIEW")

    def test_compute_intent_accuracy(self):
        records = [
            {"expected_intent": "CLOUD_DISCOVERY", "actual_intent": "AWS IAM reconnaissance"},
            {"expected_intent": "BASIC_RECON", "actual_intent": "basic_recon"},
            {"expected_intent": "AMBIGUOUS", "actual_intent": "anything"},  # Should be excluded
            {"expected_intent": "SYSTEM_DISCOVERY", "actual_intent": "gibberish noise"},  # HUMAN_REVIEW / mismatch
        ]
        summary = compute_intent_accuracy(records)
        self.assertEqual(summary["evaluable_samples"], 3)
        self.assertEqual(summary["ambiguous_excluded"], 1)
        self.assertEqual(summary["correct_matches"], 2)
        self.assertAlmostEqual(summary["accuracy"], 0.6667, places=4)

    def test_compute_cloud_reduction(self):
        # 10 cloud calls reduced to 2 -> 80% reduction
        res = compute_cloud_reduction(hierarchical_cloud_calls=2, cloud_only_cloud_calls=10)
        self.assertEqual(res["cloud_only_calls"], 10)
        self.assertEqual(res["hierarchical_cloud_calls"], 2)
        self.assertEqual(res["cloud_call_reduction_percent"], 80.0)

        # 0 calls -> 100% reduction
        res0 = compute_cloud_reduction(hierarchical_cloud_calls=0, cloud_only_cloud_calls=10)
        self.assertEqual(res0["cloud_call_reduction_percent"], 100.0)

        # Baseline 0 edge case
        res_edge = compute_cloud_reduction(hierarchical_cloud_calls=0, cloud_only_cloud_calls=0)
        self.assertEqual(res_edge["cloud_call_reduction_percent"], 0.0)

    def test_compute_latency_summary(self):
        latencies = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0]
        summary = compute_latency_summary(latencies)
        self.assertEqual(summary["sample_count"], 10)
        self.assertEqual(summary["mean"], 55.0)
        self.assertEqual(summary["median"], 55.0)
        self.assertAlmostEqual(summary["p90"], 90.0, places=0)
        self.assertAlmostEqual(summary["p95"], 100.0, places=0)
        self.assertEqual(summary["min"], 10.0)
        self.assertEqual(summary["max"], 100.0)

        # Empty list edge case
        empty_summary = compute_latency_summary([])
        self.assertEqual(empty_summary["sample_count"], 0)
        self.assertEqual(empty_summary["mean"], 0.0)

    def test_calculate_token_cost(self):
        # 1M prompt @ $0.075, 1M completion @ $0.30
        cost = calculate_token_cost(
            prompt_tokens=1_000_000,
            completion_tokens=1_000_000,
            input_cost_per_1m=0.075,
            output_cost_per_1m=0.30,
        )
        self.assertAlmostEqual(cost, 0.375, places=4)

        # No rates -> returns None
        self.assertIsNone(calculate_token_cost(100, 100))


class TestModeIsolation(unittest.TestCase):
    """Verifies that evaluation modes isolate execution tiers strictly."""

    def test_rule_only_mode_calls_zero_llms(self):
        sample = {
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

        config = ExperimentConfig(
            experiment_id="test-iso",
            mode=EvaluationMode.RULE_ONLY,
            dataset_path="experiments/phase9/dataset/cd_eval_v1.json",
        )

        with patch("backend.api.llm_providers.ollama_provider.OllamaProvider.generate_json_sync") as mock_ollama, \
             patch("backend.api.llm_providers.gemini_provider.GeminiProvider.generate_json_sync") as mock_gemini:
            
            res = asyncio.run(evaluate_single_sample(sample, config))
            
            self.assertEqual(res["mode"], "RULE_ONLY")
            self.assertEqual(res["cto_final_tier"], "RULE_BASED")
            self.assertEqual(res["status"], "SUCCESS")
            self.assertEqual(res["cloud_llm_call_count"], 0)
            self.assertEqual(res["local_llm_call_count"], 0)
            self.assertEqual(res["rule_engine_use"], 1)

            # Assert strictly that no LLM calls took place
            mock_ollama.assert_not_called()
            mock_gemini.assert_not_called()


class TestFOVAblation(unittest.TestCase):
    """Verifies FOV ablation evaluator correctly detects hallucinations and discrepancies."""

    def test_ablation_detection_of_violations(self):
        canonical_commands = ["id", "whoami"]
        canonical_mitre = ["T1033"]
        protected_facts = {"auth_outcome": "rejected"}

        # Raw output that hallucinates unexecuted command 'aws s3 ls' and unobserved MITRE 'T1530'
        raw_output = {
            "claims": [
                {"claim_type": "OBSERVATION", "statement": "Attacker checked identity", "evidence_refs": ["whoami"]},
                {"claim_type": "OBSERVATION", "statement": "Attacker listed buckets", "evidence_refs": ["aws s3 ls"]},
            ],
            "mitre_interpretation": ["T1033", "T1530"],
            "shell_granted": True,  # Contradiction: auth failed
        }

        # Validated output where FOV quarantined the unevidenced claim and unobserved MITRE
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

        self.assertEqual(res["raw_unsupported_observations_count"], 1)
        self.assertEqual(res["raw_unobserved_mitre_count"], 1)
        self.assertEqual(res["raw_contradictions_count"], 1)
        self.assertEqual(res["raw_total_errors"], 3)
        self.assertEqual(res["post_fov_total_errors"], 0)
        self.assertEqual(res["errors_prevented_by_fov"], 3)
        self.assertEqual(res["claims_quarantined_by_fov"], 1)

        # Aggregate metrics
        agg = compute_ablation_aggregate([res])
        self.assertEqual(agg["total_runs"], 1)
        self.assertEqual(agg["raw_total_errors"], 3)
        self.assertEqual(agg["post_fov_total_errors"], 0)
        self.assertEqual(agg["total_errors_prevented"], 3)
        self.assertEqual(agg["hallucination_reduction_percent"], 100.0)


class TestResultManifestHashing(unittest.TestCase):
    """Verifies result manifest generation and file SHA-256 calculation."""

    def test_compute_file_sha256(self):
        test_file = Path(__file__).resolve().parent / "_test_temp_hash.txt"
        test_file.write_text("CloudDecept SHA-256 test string\n", encoding="utf-8")
        try:
            h = compute_file_sha256(str(test_file))
            self.assertEqual(len(h), 64)
            self.assertEqual(h, compute_file_sha256(str(test_file)))
        finally:
            if test_file.exists():
                test_file.unlink()

    def test_execute_run_manifest_structure(self):
        cfg = ExperimentConfig(
            experiment_id="test-mini-run",
            mode=EvaluationMode.RULE_ONLY,
            dataset_path="experiments/phase9/dataset/cd_eval_v1.json",
            max_samples=2,
            output_dir="experiments/phase9/results/test_tmp",
        )
        try:
            manifest = asyncio.run(execute_run(cfg, run_dde=False))
            self.assertEqual(manifest["experiment_id"], "test-mini-run")
            self.assertEqual(manifest["mode"], "RULE_ONLY")
            self.assertEqual(manifest["execution_parameters"]["sample_count"], 2)
            self.assertEqual(manifest["dataset_hash"], "34812bb32f7eac3415573641d1f55795377ee692f31f1d958a608d2ff001402a")
            self.assertIn("version_manifest", manifest)
            self.assertIn("threshold_configuration", manifest)
            self.assertIn("result_files", manifest)
            self.assertIn("raw_results_jsonl", manifest["result_files"])

            raw_file = Path(cfg.output_dir) / manifest["result_files"]["raw_results_jsonl"]["filename"]
            self.assertTrue(raw_file.exists())
            self.assertEqual(
                compute_file_sha256(str(raw_file)),
                manifest["result_files"]["raw_results_jsonl"]["sha256"],
            )
        finally:
            # Clean up test output directory
            tmp_dir = Path("experiments/phase9/results/test_tmp")
            if tmp_dir.exists():
                for f in tmp_dir.glob("*"):
                    try:
                        f.unlink()
                    except Exception:
                        pass
                try:
                    tmp_dir.rmdir()
                except Exception:
                    pass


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


if __name__ == "__main__":
    unittest.main()
