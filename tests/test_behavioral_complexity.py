"""
Tests for Behavioral Complexity Score (BCS) Engine — CloudDecept Patent Research Module

Covers:
- CASE 1: Basic Reconnaissance (LOW)
- CASE 2: System Discovery (LOW / MODERATE)
- CASE 3: Account + File Discovery (MODERATE)
- CASE 4: Cloud Discovery (higher than basic recon, MODERATE)
- CASE 5: Multi-Stage Complex Session (HIGH)
- CASE 6: Many Repetitive Commands (dampened, LOW)
- CASE 7: Duplicated Auth Telemetry (deduplicated, no inflation)
- Story A validation (9707d005efc0 canonical 17 commands, HIGH)
- Factor naming: behavioral_sophistication
- Scoring version: bcs-v1.1
- Integration with get_session_case_file and endpoint
"""

import unittest
from backend.api.behavior_complexity import (
    compute_behavioral_complexity,
    classify_complexity_level,
    SCORING_VERSION,
    MAX_TOTAL_SCORE,
    evaluate_behavioral_sophistication,
    evaluate_sensitive_activity,
    evaluate_cloud_activity,
)


class TestBehavioralComplexityScore(unittest.TestCase):
    """Deterministic regression suite for Behavioral Complexity Score (BCS)."""

    def test_version_and_factor_keys(self):
        """Verify scoring version is bcs-v1.1 and behavioral_sophistication is the factor key."""
        self.assertEqual(SCORING_VERSION, "bcs-v1.1")
        result = compute_behavioral_complexity(commands=["whoami"])
        self.assertIn("behavioral_sophistication", result.factors)
        self.assertNotIn("behavioral_novelty", result.factors)
        self.assertEqual(result.scoring_version, "bcs-v1.1")

    def test_case_1_basic_recon(self):
        """CASE 1: Basic Recon (whoami, pwd, hostname) -> LOW complexity (0.0 - 3.0)."""
        cmds = ["whoami", "pwd", "hostname"]
        result = compute_behavioral_complexity(commands=cmds)

        self.assertLessEqual(result.behavioral_complexity_score, 3.0)
        self.assertEqual(result.complexity_level, "LOW")
        self.assertEqual(result.scoring_version, SCORING_VERSION)
        self.assertIn("command_diversity", result.factors)
        self.assertIn("session_complexity", result.factors)
        self.assertIn("behavioral_sophistication", result.factors)

    def test_case_2_system_discovery(self):
        """CASE 2: System Discovery (whoami, id, uname -a, hostname, ps aux) -> LOW or MODERATE."""
        cmds = ["whoami", "id", "uname -a", "hostname", "ps aux"]
        result = compute_behavioral_complexity(
            commands=cmds,
            mitre_techniques=[{"technique_id": "T1082", "name": "System Information Discovery", "tactic": "Discovery"}]
        )

        self.assertIn(result.complexity_level, ["LOW", "MODERATE"])
        self.assertLessEqual(result.behavioral_complexity_score, 6.0)
        # Should be more complex than Case 1
        case_1 = compute_behavioral_complexity(commands=["whoami", "pwd", "hostname"])
        self.assertGreater(result.behavioral_complexity_score, case_1.behavioral_complexity_score)

    def test_case_3_account_file_discovery(self):
        """CASE 3: Account + File Discovery (cat /etc/passwd, cat /etc/group, ls -la, find /etc ...) -> MODERATE (>3.0 - 6.0)."""
        cmds = [
            "cat /etc/passwd",
            "cat /etc/group",
            "ls -la",
            "find /etc -maxdepth 1 -type f"
        ]
        techs = [
            {"technique_id": "T1087.001", "name": "Account Discovery", "tactic": "Discovery"},
            {"technique_id": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"},
        ]
        result = compute_behavioral_complexity(commands=cmds, mitre_techniques=techs)

        self.assertEqual(result.complexity_level, "MODERATE")
        self.assertGreater(result.behavioral_complexity_score, 3.0)
        self.assertLessEqual(result.behavioral_complexity_score, 6.0)
        self.assertGreater(result.factors["sensitive_activity"].score, 0.5)

    def test_case_4_cloud_discovery(self):
        """CASE 4: Cloud Discovery (system/account + aws sts get-caller-identity + aws ec2 describe-instances) -> higher than basic recon."""
        case_1 = compute_behavioral_complexity(commands=["whoami", "pwd", "hostname"])

        cmds = [
            "whoami",
            "id",
            "aws sts get-caller-identity",
            "aws ec2 describe-instances",
        ]
        techs = [
            {"technique_id": "T1087.001", "name": "Account Discovery", "tactic": "Discovery"},
            {"technique_id": "T1550.001", "name": "Use Alternate Authentication Material", "tactic": "Lateral Movement"},
            {"technique_id": "T1059.009", "name": "Cloud API", "tactic": "Execution"},
            {"technique_id": "T1526", "name": "Cloud Service Discovery", "tactic": "Discovery"},
        ]
        result = compute_behavioral_complexity(commands=cmds, mitre_techniques=techs)

        # Must be distinctly higher than basic reconnaissance
        self.assertGreater(result.behavioral_complexity_score, case_1.behavioral_complexity_score + 2.0)
        self.assertGreaterEqual(result.factors["cloud_activity"].score, 1.0)
        self.assertTrue(any("Cloud" in exp for exp in result.explanation))

        # Check domain disjointness: aws sts must NOT trigger sensitive_activity
        sens = evaluate_sensitive_activity(["aws sts get-caller-identity"])
        self.assertEqual(sens.score, 0.0)
        self.assertNotIn("credential & token harvesting", sens.reason)

    def test_case_5_multi_stage_complex_session(self):
        """CASE 5: Multi-Stage Complex Session (auth + system + account + filesystem + network + cloud) -> HIGH or VERY HIGH."""
        cmds = [
            "whoami",
            "id",
            "uname -a",
            "cat /etc/passwd",
            "cat /etc/group",
            "ls -la /var/log",
            "find /etc -type f",
            "ip addr",
            "ip route",
            "netstat -antp",
            "aws sts get-caller-identity",
            "aws ec2 describe-instances",
            "aws s3 ls",
            "exit",
        ]
        auth = [{"username": "root", "success": True, "auth_method": "password"}]
        techs = [
            {"technique_id": "T1082", "name": "System Information Discovery", "tactic": "Discovery"},
            {"technique_id": "T1087.001", "name": "Account Discovery", "tactic": "Discovery"},
            {"technique_id": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"},
            {"technique_id": "T1049", "name": "System Network Connections Discovery", "tactic": "Discovery"},
            {"technique_id": "T1059.009", "name": "Cloud API", "tactic": "Execution"},
            {"technique_id": "T1550.001", "name": "Application Access Token", "tactic": "Lateral Movement"},
            {"technique_id": "T1526", "name": "Cloud Service Discovery", "tactic": "Discovery"},
        ]
        session_data = {"auth_success": True, "auth_outcome": "accepted"}

        result = compute_behavioral_complexity(
            commands=cmds,
            auth_attempts=auth,
            mitre_techniques=techs,
            session_data=session_data
        )

        self.assertIn(result.complexity_level, ["HIGH", "VERY HIGH"])
        self.assertGreater(result.behavioral_complexity_score, 6.0)

    def test_case_6_many_repetitive_commands(self):
        """CASE 6: Repetitive Commands (same command repeated 50 times) -> must NOT become HIGH."""
        cmds = ["whoami"] * 50
        result = compute_behavioral_complexity(commands=cmds)

        self.assertEqual(result.complexity_level, "LOW")
        self.assertLessEqual(result.behavioral_complexity_score, 3.0)
        self.assertIn("Repetitive", result.factors["command_diversity"].reason)

    def test_case_7_duplicated_auth_telemetry_paired_invariance(self):
        """
        CASE 7: Explicit paired auth dedup invariance test.
        A: same session with exactly 1 unique authentication event.
        B: identical session with that same event replayed/duplicated 500 times.
        Assert: BCS(A) == BCS(B) and authentication_complexity(A) == authentication_complexity(B).
        Raw ClickHouse replay/retry volume must have zero effect on BCS.
        """
        single_auth = [{"username": "root", "success": True, "auth_method": "password"}]
        replayed_auth = [{"username": "root", "success": True, "auth_method": "password"} for _ in range(500)]

        cmds = ["whoami", "id", "pwd"]
        res_a = compute_behavioral_complexity(commands=cmds, auth_attempts=single_auth)
        res_b = compute_behavioral_complexity(commands=cmds, auth_attempts=replayed_auth)

        # Exact paired equality checks
        self.assertEqual(res_a.behavioral_complexity_score, res_b.behavioral_complexity_score)
        self.assertEqual(
            res_a.factors["authentication_complexity"].score,
            res_b.factors["authentication_complexity"].score
        )
        self.assertEqual(res_a.behavioral_complexity_score, 2.0)
        self.assertEqual(res_a.factors["authentication_complexity"].score, 0.5)

    def test_privilege_wording_factual_semantics(self):
        """
        Verify sudo -l and su - are evaluated factually without claiming unsupported privilege escalation.
        sudo -l -> 'privilege capability discovery'
        su - -> 'attempted privilege transition'
        """
        res_sudo = evaluate_sensitive_activity(["sudo -l"])
        self.assertGreater(res_sudo.score, 0.0)
        self.assertIn("privilege capability discovery", res_sudo.reason)
        self.assertNotIn("privilege escalation", res_sudo.reason)

        res_su = evaluate_sensitive_activity(["su -"])
        self.assertGreater(res_su.score, 0.0)
        self.assertIn("attempted privilege transition", res_su.reason)
        self.assertNotIn("privilege escalation", res_su.reason)

    def test_session_termination_does_not_inflate_complexity(self):
        """
        Verify exit/logout does NOT add an attack stage or inflate BCS.
        whoami only vs whoami + exit must have identical session_complexity score.
        """
        res_whoami = compute_behavioral_complexity(commands=["whoami"])
        res_whoami_exit = compute_behavioral_complexity(commands=["whoami", "exit"])

        self.assertEqual(
            res_whoami.factors["session_complexity"].score,
            res_whoami_exit.factors["session_complexity"].score
        )
        self.assertNotIn(
            "Controlled Session Termination",
            res_whoami_exit.factors["session_complexity"].reason
        )

    def test_story_a_validation(self):
        """
        PART F: Story A (9707d005efc0) validation.
        Canonical 17 commands, 1 auth, 5 techniques across 3 tactics.
        """
        story_a_cmds = [
            "whoami",
            "id",
            "pwd",
            "uname -a",
            "cat /etc/os-release",
            "ls -la",
            "find /etc -maxdepth 1 -type f",
            "ip addr",
            "ip addr",
            "ip route",
            "ip route",
            "cat /etc/hosts",
            "cat /etc/passwd",
            "cat /etc/group",
            "aws sts get-caller-identity",
            "aws ec2 describe-instances",
            "exit"
        ]
        self.assertEqual(len(story_a_cmds), 17)

        auth = [{"username": "root", "success": True, "auth_method": "password"}]
        techs = [
            {"technique_id": "T1550.001", "name": "Use Alternate Authentication Material: Application Access Token", "tactic": "Lateral Movement"},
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
        assessment = {
            "intent": "system discovery",
            "skill_level": 4,
            "threat_score": 40,
        }

        result = compute_behavioral_complexity(
            commands=story_a_cmds,
            auth_attempts=auth,
            mitre_techniques=techs,
            session_data=sess,
            assessment_data=assessment,
        )

        # Story A spans 5 stages, cloud discovery, sensitive files, 10 distinct tools -> HIGH
        self.assertGreater(result.behavioral_complexity_score, 6.0)
        self.assertEqual(result.complexity_level, "HIGH")
        self.assertEqual(len(result.factors), 7)
        self.assertGreaterEqual(result.factors["cloud_activity"].score, 1.5)
        self.assertGreaterEqual(result.factors["mitre_diversity"].score, 1.3)
        self.assertGreaterEqual(result.factors["command_diversity"].score, 1.2)
        self.assertGreaterEqual(result.factors["sensitive_activity"].score, 1.0)
        self.assertGreaterEqual(result.factors["behavioral_sophistication"].score, 0.7)

    def test_schema_and_immutability(self):
        """Verify output schema dictionary format and evidence immutability."""
        input_cmds = [{"command": "whoami"}]
        input_auth = [{"username": "admin"}]
        input_techs = ["T1082"]

        result = compute_behavioral_complexity(
            commands=input_cmds,
            auth_attempts=input_auth,
            mitre_techniques=input_techs
        )

        d = result.to_dict()
        self.assertIn("behavioral_complexity_score", d)
        self.assertIn("complexity_level", d)
        self.assertIn("factors", d)
        self.assertIn("explanation", d)
        self.assertIn("scoring_version", d)
        self.assertEqual(d["scoring_version"], "bcs-v1.1")
        self.assertIn("behavioral_sophistication", d["factors"])

        # Input lists should not be modified
        self.assertEqual(len(input_cmds), 1)
        self.assertEqual(len(input_auth), 1)
        self.assertEqual(len(input_techs), 1)

    def test_case_file_integration(self):
        """Verify BCS calculation directly against reconstructed case_file payload."""
        case_file = {
            "session": {
                "session_id": "9707d005efc0",
                "attacker_ip": "175.207.59.187",
                "country": "South Korea",
                "auth_outcome": "accepted",
                "commands_executed": 17,
            },
            "auth_attempts": [{"username": "root", "success": True}],
            "commands": [{"command": "whoami"}, {"command": "id"}, {"command": "pwd"}],
            "threat_intel": {
                "techniques": [{"technique_id": "T1082", "name": "System Info Discovery", "tactic": "Discovery"}]
            },
        }

        result = compute_behavioral_complexity(case_file=case_file)
        self.assertIsInstance(result.behavioral_complexity_score, float)
        self.assertEqual(result.complexity_level, "LOW")
        self.assertEqual(result.scoring_version, "bcs-v1.1")


if __name__ == "__main__":
    unittest.main()
