"""
Tests for Hierarchical Analysis Router (HAR) — CloudDecept Patent Research Module

Covers:
- PART I: Calibrated Scenario Tests (Cases 1-7 and Story A)
- BCS -> HAR integration invariance test (authoritative BCS consumption)
- PART J: Boundary Tests (0.0, 3.49, 3.50, 7.49, 7.50, 10.0, Invalid/NaN/None)
- PART K: Configuration Tests (Environment overrides, alias compatibility, validation failures)
- Dominant factor extraction and explainable reasoning
- Versioning (har-v1, bcs-v1.1)
- Reproducible research logging object structure
"""

import math
import os
import unittest
from unittest.mock import patch

from backend.api.analysis_router import (
    route_analysis,
    get_router_thresholds,
    RouterThresholds,
    ROUTING_VERSION,
    DEFAULT_LOCAL_LLM_MIN_BCS,
    DEFAULT_CLOUD_LLM_MIN_BCS,
)
from backend.api.behavior_complexity import (
    compute_behavioral_complexity,
    SCORING_VERSION as BCS_SCORING_VERSION,
)


class TestHierarchicalAnalysisRouter(unittest.TestCase):
    """Deterministic regression suite for Hierarchical Analysis Router (HAR v1)."""

    def setUp(self):
        """Ensure clean environment before each test."""
        os.environ.pop("ANALYSIS_LOCAL_LLM_MIN_BCS", None)
        os.environ.pop("ANALYSIS_CLOUD_LLM_MIN_BCS", None)
        os.environ.pop("ANALYSIS_RULE_MAX_BCS", None)
        os.environ.pop("ANALYSIS_CLOUD_MIN_BCS", None)

    # =========================================================================
    # INTEGRATION INVARIANCE TEST
    # =========================================================================

    def test_bcs_har_integration_invariance(self):
        """Assert BCS returned by behavior_complexity.py == BCS embedded in HAR decision."""
        test_command_sets = [
            ["whoami"],
            ["whoami", "pwd", "hostname"],
            ["cat /etc/passwd", "ls -la"],
            ["aws sts get-caller-identity", "aws ec2 describe-instances"],
        ]
        for cmds in test_command_sets:
            bcs = compute_behavioral_complexity(commands=cmds)
            route = route_analysis(bcs)
            # Invariant: HAR must strictly consume and embed the authoritative BCS
            self.assertEqual(bcs.behavioral_complexity_score, route.behavioral_complexity_score)
            self.assertEqual(bcs.scoring_version, route.bcs_version)

    # =========================================================================
    # PART I — CALIBRATED SCENARIO ROUTING TESTS
    # =========================================================================

    def test_case_1_basic_recon_routes_to_rule_based(self):
        """Case 1: Basic Recon (whoami, pwd, hostname) BCS 1.20 -> RULE_BASED."""
        bcs = compute_behavioral_complexity(commands=["whoami", "pwd", "hostname"])
        self.assertEqual(bcs.behavioral_complexity_score, 1.20)
        self.assertLess(bcs.behavioral_complexity_score, 3.50)

        route = route_analysis(bcs)
        self.assertEqual(route.analysis_tier, "RULE_BASED")
        self.assertEqual(route.provider, "rule_engine")
        self.assertEqual(route.routing_version, ROUTING_VERSION)
        self.assertEqual(route.bcs_version, BCS_SCORING_VERSION)
        self.assertEqual(route.behavioral_complexity_score, 1.20)
        self.assertTrue(any("below local-model threshold" in r for r in route.reason))

    def test_case_2_system_discovery_routes_to_rule_based(self):
        """Case 2: System Discovery BCS 2.30 -> RULE_BASED."""
        bcs = compute_behavioral_complexity(
            commands=["whoami", "id", "uname -a", "hostname", "ps aux"],
            mitre_techniques=[{"technique_id": "T1082", "name": "System Information Discovery", "tactic": "Discovery"}]
        )
        self.assertEqual(bcs.behavioral_complexity_score, 2.30)
        self.assertLess(bcs.behavioral_complexity_score, 3.50)

        route = route_analysis(bcs)
        self.assertEqual(route.analysis_tier, "RULE_BASED")
        self.assertEqual(route.provider, "rule_engine")

    def test_case_3_account_file_discovery_routes_to_rule_based(self):
        """Case 3: Account + File Discovery BCS 3.30 -> RULE_BASED."""
        bcs = compute_behavioral_complexity(
            commands=["cat /etc/passwd", "cat /etc/group", "ls -la", "find /etc -maxdepth 1 -type f"],
            mitre_techniques=[
                {"technique_id": "T1087.001", "name": "Account Discovery", "tactic": "Discovery"},
                {"technique_id": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"}
            ]
        )
        self.assertEqual(bcs.behavioral_complexity_score, 3.30)
        self.assertLess(bcs.behavioral_complexity_score, 3.50)

        route = route_analysis(bcs)
        self.assertEqual(route.analysis_tier, "RULE_BASED")
        self.assertEqual(route.provider, "rule_engine")

    def test_case_4_cloud_discovery_routes_to_local_llm(self):
        """Case 4: Cloud Discovery BCS 4.50 -> LOCAL_LLM."""
        bcs = compute_behavioral_complexity(
            commands=["whoami", "id", "aws sts get-caller-identity", "aws ec2 describe-instances"],
            mitre_techniques=[
                {"technique_id": "T1087.001", "name": "Account Discovery", "tactic": "Discovery"},
                {"technique_id": "T1550.001", "name": "Use Alternate Authentication Material", "tactic": "Lateral Movement"},
                {"technique_id": "T1059.009", "name": "Cloud API", "tactic": "Execution"},
                {"technique_id": "T1526", "name": "Cloud Service Discovery", "tactic": "Discovery"}
            ]
        )
        self.assertEqual(bcs.behavioral_complexity_score, 4.50)
        self.assertGreaterEqual(bcs.behavioral_complexity_score, 3.50)
        self.assertLess(bcs.behavioral_complexity_score, 7.50)

        route = route_analysis(bcs)
        self.assertEqual(route.analysis_tier, "LOCAL_LLM")
        self.assertEqual(route.provider, "ollama")
        self.assertIn("cloud_activity", route.dominant_factors)
        self.assertTrue(any("Selected LOCAL_LLM" in r for r in route.reason))

    def test_case_5_multi_stage_complex_routes_to_cloud_llm(self):
        """Case 5: Multi-Stage Complex BCS 7.99 -> CLOUD_LLM."""
        cmds = [
            "whoami", "id", "uname -a", "cat /etc/passwd", "cat /etc/group",
            "ls -la /var/log", "find /etc -type f", "ip addr", "ip route", "netstat -antp",
            "aws sts get-caller-identity", "aws ec2 describe-instances", "aws s3 ls", "exit"
        ]
        auth = [{"username": "root", "success": True, "auth_method": "password"}]
        techs = [
            {"technique_id": "T1082", "name": "System Information Discovery", "tactic": "Discovery"},
            {"technique_id": "T1087.001", "name": "Account Discovery", "tactic": "Discovery"},
            {"technique_id": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"},
            {"technique_id": "T1049", "name": "System Network Connections Discovery", "tactic": "Discovery"},
            {"technique_id": "T1059.009", "name": "Cloud API", "tactic": "Execution"},
            {"technique_id": "T1550.001", "name": "Application Access Token", "tactic": "Lateral Movement"},
            {"technique_id": "T1526", "name": "Cloud Service Discovery", "tactic": "Discovery"}
        ]
        sess = {"auth_success": True, "auth_outcome": "accepted"}

        bcs = compute_behavioral_complexity(
            commands=cmds,
            auth_attempts=auth,
            mitre_techniques=techs,
            session_data=sess
        )
        self.assertEqual(bcs.behavioral_complexity_score, 7.99)
        self.assertGreaterEqual(bcs.behavioral_complexity_score, 7.50)

        route = route_analysis(bcs)
        self.assertEqual(route.analysis_tier, "CLOUD_LLM")
        self.assertEqual(route.provider, "gemini")
        self.assertTrue(any("Selected CLOUD_LLM" in r for r in route.reason))

    def test_case_6_repeated_whoami_routes_to_rule_based(self):
        """Case 6: 50x Repeated whoami BCS 0.32 -> RULE_BASED."""
        bcs = compute_behavioral_complexity(commands=["whoami"] * 50)
        self.assertEqual(bcs.behavioral_complexity_score, 0.32)
        self.assertLess(bcs.behavioral_complexity_score, 3.50)

        route = route_analysis(bcs)
        self.assertEqual(route.analysis_tier, "RULE_BASED")
        self.assertEqual(route.provider, "rule_engine")

    def test_case_7_duplicated_auth_routes_to_rule_based(self):
        """Case 7: Duplicated auth telemetry BCS 2.00 -> RULE_BASED."""
        single_auth = [{"username": "root", "success": True, "auth_method": "password"}]
        replayed_auth = [{"username": "root", "success": True, "auth_method": "password"} for _ in range(500)]
        cmds = ["whoami", "id", "pwd"]

        bcs_a = compute_behavioral_complexity(commands=cmds, auth_attempts=single_auth)
        bcs_b = compute_behavioral_complexity(commands=cmds, auth_attempts=replayed_auth)

        route_a = route_analysis(bcs_a)
        route_b = route_analysis(bcs_b)

        self.assertEqual(route_a.analysis_tier, "RULE_BASED")
        self.assertEqual(route_b.analysis_tier, "RULE_BASED")
        self.assertEqual(route_a.analysis_tier, route_b.analysis_tier)
        self.assertEqual(route_a.provider, route_b.provider)
        self.assertEqual(route_a.behavioral_complexity_score, 2.00)

    def test_story_a_routes_to_cloud_llm(self):
        """Story A canonical 17 commands (9707d005efc0) BCS 7.99 -> CLOUD_LLM (gemini)."""
        story_a_cmds = [
            "whoami", "id", "pwd", "uname -a", "cat /etc/os-release", "ls -la",
            "find /etc -maxdepth 1 -type f", "ip addr", "ip addr", "ip route",
            "ip route", "cat /etc/hosts", "cat /etc/passwd", "cat /etc/group",
            "aws sts get-caller-identity", "aws ec2 describe-instances", "exit"
        ]
        auth = [{"username": "root", "success": True, "auth_method": "password"}]
        techs = [
            {"technique_id": "T1550.001", "name": "Use Alternate Authentication Material", "tactic": "Lateral Movement"},
            {"technique_id": "T1059.009", "name": "Command and Scripting Interpreter: Cloud API", "tactic": "Execution"},
            {"technique_id": "T1087.001", "name": "Account Discovery: Local Account", "tactic": "Discovery"},
            {"technique_id": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"},
            {"technique_id": "T1526", "name": "Cloud Service Discovery", "tactic": "Discovery"}
        ]
        sess = {
            "session_id": "9707d005efc0",
            "attacker_ip": "175.207.59.187",
            "country": "South Korea",
            "auth_outcome": "accepted",
            "auth_success": True,
            "commands_executed": 17,
            "duration_seconds": 57,
        }

        bcs = compute_behavioral_complexity(
            commands=story_a_cmds,
            auth_attempts=auth,
            mitre_techniques=techs,
            session_data=sess,
        )
        self.assertEqual(bcs.behavioral_complexity_score, 7.99)

        route = route_analysis(bcs)
        self.assertEqual(route.analysis_tier, "CLOUD_LLM")
        self.assertEqual(route.provider, "gemini")
        self.assertEqual(route.routing_version, "har-v1")
        self.assertEqual(route.bcs_version, "bcs-v1.1")
        self.assertIn("cloud_activity", route.dominant_factors)
        self.assertEqual(route.thresholds["local_llm_min_bcs"], 3.50)
        self.assertEqual(route.thresholds["cloud_llm_min_bcs"], 7.50)

    # =========================================================================
    # PART J — BOUNDARY TESTS
    # =========================================================================

    def test_boundary_values(self):
        """Explicit boundary tests around 3.50 and 7.50."""
        # 0.0 -> RULE_BASED
        self.assertEqual(route_analysis(0.0).analysis_tier, "RULE_BASED")

        # 3.49 -> RULE_BASED
        self.assertEqual(route_analysis(3.49).analysis_tier, "RULE_BASED")

        # 3.50 -> LOCAL_LLM
        self.assertEqual(route_analysis(3.50).analysis_tier, "LOCAL_LLM")

        # 7.49 -> LOCAL_LLM
        self.assertEqual(route_analysis(7.49).analysis_tier, "LOCAL_LLM")

        # 7.50 -> CLOUD_LLM
        self.assertEqual(route_analysis(7.50).analysis_tier, "CLOUD_LLM")

        # 10.0 -> CLOUD_LLM
        self.assertEqual(route_analysis(10.0).analysis_tier, "CLOUD_LLM")

    def test_invalid_and_out_of_range_scores_fail_safely(self):
        """Verify None, NaN, negative, and >10.0 scores raise ValueError."""
        with self.assertRaises(ValueError):
            route_analysis(None)

        with self.assertRaises(ValueError):
            route_analysis(float("nan"))

        with self.assertRaises(ValueError):
            route_analysis(-0.01)

        with self.assertRaises(ValueError):
            route_analysis(10.01)

        with self.assertRaises(ValueError):
            route_analysis("not-a-number")

    # =========================================================================
    # PART K — CONFIGURATION & THRESHOLD TESTS
    # =========================================================================

    def test_custom_thresholds_override(self):
        """Changing thresholds alters routing without code modification."""
        custom_thresh = RouterThresholds(local_llm_min_bcs=4.0, cloud_llm_min_bcs=8.0)

        # Score 3.7: With default (3.5) -> LOCAL_LLM; With custom (4.0) -> RULE_BASED
        route_default = route_analysis(3.7)
        route_custom = route_analysis(3.7, thresholds=custom_thresh)

        self.assertEqual(route_default.analysis_tier, "LOCAL_LLM")
        self.assertEqual(route_custom.analysis_tier, "RULE_BASED")

        # Score 7.6: With default (7.5) -> CLOUD_LLM; With custom (8.0) -> LOCAL_LLM
        route_default_high = route_analysis(7.6)
        route_custom_high = route_analysis(7.6, thresholds=custom_thresh)

        self.assertEqual(route_default_high.analysis_tier, "CLOUD_LLM")
        self.assertEqual(route_custom_high.analysis_tier, "LOCAL_LLM")

    def test_environment_variable_configuration(self):
        """Verify thresholds can be configured via environment variables."""
        with patch.dict(os.environ, {"ANALYSIS_LOCAL_LLM_MIN_BCS": "4.2", "ANALYSIS_CLOUD_LLM_MIN_BCS": "8.5"}):
            thresh = get_router_thresholds()
            self.assertEqual(thresh.local_llm_min_bcs, 4.2)
            self.assertEqual(thresh.cloud_llm_min_bcs, 8.5)

            route = route_analysis(4.0)
            self.assertEqual(route.analysis_tier, "RULE_BASED")

    def test_deprecated_environment_alias_compatibility(self):
        """Verify deprecated alias ANALYSIS_RULE_MAX_BCS correctly maps to local_llm_min_bcs."""
        with patch.dict(os.environ, {"ANALYSIS_RULE_MAX_BCS": "4.1"}):
            thresh = get_router_thresholds()
            self.assertEqual(thresh.local_llm_min_bcs, 4.1)

    def test_invalid_threshold_configuration_rejected(self):
        """Verify invalid thresholds (local >= cloud or out of [0, 10]) raise ValueError."""
        with self.assertRaises(ValueError):
            get_router_thresholds(local_min=8.0, cloud_min=5.0)

        with self.assertRaises(ValueError):
            get_router_thresholds(local_min=5.0, cloud_min=5.0)

        with self.assertRaises(ValueError):
            get_router_thresholds(local_min=-1.0, cloud_min=5.0)

        with self.assertRaises(ValueError):
            get_router_thresholds(local_min=3.0, cloud_min=11.0)

    # =========================================================================
    # PART O — RESEARCH SERIALIZATION STRUCTURE
    # =========================================================================

    def test_routing_decision_serialization(self):
        """Verify output dictionary structure matches research schema."""
        decision = route_analysis(5.2)
        d = decision.to_dict()

        expected_keys = {
            "analysis_tier",
            "provider",
            "behavioral_complexity_score",
            "bcs_version",
            "routing_version",
            "thresholds",
            "reason",
            "dominant_factors",
            "routed_at",
        }
        self.assertTrue(expected_keys.issubset(d.keys()))
        self.assertEqual(d["analysis_tier"], "LOCAL_LLM")
        self.assertEqual(d["routing_version"], "har-v1")
        self.assertEqual(d["bcs_version"], "bcs-v1.1")
        self.assertIsInstance(d["reason"], list)
        self.assertIsInstance(d["dominant_factors"], list)


if __name__ == "__main__":
    unittest.main()
