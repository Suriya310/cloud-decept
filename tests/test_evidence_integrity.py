"""
Test Suite for Canonical Forensic Evidence & Integrity Layer
Phase 4 — Canonical Forensic Evidence & Integrity Layer (cfe-v1, aev-v1)

Tests:
1. Fingerprint Boundary: Same canonical evidence -> same SHA-256 hash.
2. Invariance to Dictionary Key Permutation: Different key insertion order -> same hash.
3. Invariance to Volatile Runtime Metadata: Changing request timestamp, routed_at, latency -> same hash.
4. Sensitivity to Command Changes: Changing command text -> different hash.
5. Sensitivity to Command Chronological Order: Swapping two commands -> different hash.
6. Sensitivity to Command Addition/Removal: Adding or removing a command -> different hash.
7. Sensitivity to Auth Outcome: Changing auth outcome -> different hash.
8. Sensitivity to Deterministic Severity: Changing severity level -> different hash.
9. Sensitivity to BCS Score: Changing BCS score -> different hash.
10. Sensitivity to HAR Routing Decision: Changing HAR tier/threshold -> different hash.
11. Command Duplication Invariance: Replaying identical event_id commands -> identical hash.
12. Auth Duplication Invariance: Replaying duplicate auth rows -> identical attempt_count and hash.
13. Strict Secret Exclusion: AnalysisEvidenceView excludes passwords, API keys, database credentials.
14. Staleness Detection Helper: compare_analysis_evidence_hash returns CURRENT vs STALE.
15. Story A Reproducibility: Independent dual reconstruction of Story A (9707d005efc0) produces identical hash;
    memory-only command tampering produces divergent hash.
16. Execution Result Linkage: AnalysisExecutionResult strictly carries evidence_hash across all tiers.
17. REST API Endpoint: GET /sessions/{id}/evidence-integrity returns expected contract schema.
"""

import copy
import hashlib
import json
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "psycopg2", "psycopg2.pool"]:
    sys.modules.setdefault(mod, MagicMock())

class MockHTTPException(Exception):
    def __init__(self, status_code: int = 500, detail: str = ""):
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"{status_code}: {detail}")

fastapi_mock = sys.modules.setdefault("fastapi", MagicMock())
fastapi_mock.HTTPException = MockHTTPException
fastapi_mock.FastAPI.return_value.get.side_effect = lambda *a, **kw: lambda f: f
fastapi_mock.FastAPI.return_value.post.side_effect = lambda *a, **kw: lambda f: f
fastapi_mock.Query.side_effect = lambda default=None, **kw: default

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.api.evidence_integrity import (
    CanonicalForensicEvidence,
    CanonicalSession,
    CanonicalAuthentication,
    CanonicalCommand,
    CanonicalMitreObservation,
    CanonicalAssessment,
    CanonicalBehavioralComplexity,
    CanonicalRouting,
    CanonicalProvenance,
    AnalysisEvidenceView,
    create_analysis_evidence_view,
    build_canonical_forensic_evidence,
    compare_analysis_evidence_hash,
    SecurityError,
    EVIDENCE_SCHEMA_VERSION,
    ANALYSIS_EVIDENCE_VERSION,
    HASH_ALGORITHM,
)
from backend.api.behavior_complexity import (
    BehavioralComplexityResult,
    FactorScore,
    SCORING_VERSION as BCS_SCORING_VERSION,
)
from backend.api.analysis_router import (
    RoutingDecision,
    route_analysis,
    ROUTING_VERSION,
)
from backend.api.analysis_executor import (
    AnalysisExecutionResult,
    execute_session_analysis,
)


def make_standard_canonical_evidence(
    session_id="test-session-cfe-001",
    severity="MEDIUM",
    bcs_score=4.20,
    tier="LOCAL_LLM",
    commands=None,
    auth_outcome="accepted",
):
    """Helper creating a baseline CanonicalForensicEvidence object."""
    if commands is None:
        commands = [
            CanonicalCommand(
                event_id="cmd-evt-001",
                timestamp="2026-10-09T12:00:01Z",
                command="whoami",
                arguments="",
                exit_code=0,
                category="recon",
            ),
            CanonicalCommand(
                event_id="cmd-evt-002",
                timestamp="2026-10-09T12:00:05Z",
                command="uname -a",
                arguments="",
                exit_code=0,
                category="recon",
            ),
        ]

    return CanonicalForensicEvidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        session=CanonicalSession(
            session_id=session_id,
            sensor_id="cowrie-sensor-1",
            session_start="2026-10-09T12:00:00Z",
            session_end="2026-10-09T12:01:00Z",
            duration_seconds=60,
            source_classification="ssh",
            shell_granted=True,
        ),
        authentication=CanonicalAuthentication(
            auth_outcome=auth_outcome,
            authenticated_session=(auth_outcome == "accepted"),
            unique_usernames=["root"],
            attempt_count=1,
            event_ids=["auth-evt-001"],
        ),
        commands=commands,
        mitre_observations=[
            CanonicalMitreObservation(
                technique_id="T1033",
                name="System Owner/User Discovery",
                tactic="Discovery",
            ),
            CanonicalMitreObservation(
                technique_id="T1082",
                name="System Information Discovery",
                tactic="Discovery",
            ),
        ],
        deterministic_assessment=CanonicalAssessment(
            intent="Host and Environment Reconnaissance",
            threat_score=55,
            verified_severity=severity,
            skill_level=2,
        ),
        behavioral_complexity=CanonicalBehavioralComplexity(
            behavioral_complexity_score=bcs_score,
            complexity_level="MODERATE",
            scoring_version="bcs-v1.1",
            factors={"discovery_diversity": 1.20, "execution_tempo": 0.80},
        ),
        routing=CanonicalRouting(
            analysis_tier=tier,
            provider="ollama" if tier == "LOCAL_LLM" else "rule_engine",
            routing_version="har-v1",
            thresholds={"cloud_llm_min_bcs": 7.50, "local_llm_min_bcs": 3.50},
        ),
        provenance=CanonicalProvenance(
            sensor_id="cowrie-sensor-1",
        ),
    )


class TestEvidenceIntegrity(unittest.IsolatedAsyncioTestCase):
    """Exhaustive test suite for forensic evidence canonicalization and integrity."""

    def test_fingerprint_boundary_same_evidence_same_hash(self):
        """Assert identical canonical evidence produces identical SHA-256 fingerprint."""
        ev1 = make_standard_canonical_evidence()
        ev2 = make_standard_canonical_evidence()

        h1 = ev1.compute_evidence_hash()
        h2 = ev2.compute_evidence_hash()

        self.assertEqual(len(h1), 64)
        self.assertEqual(h1, h2)
        self.assertEqual(ev1.get_fingerprint()["evidence_hash"], h1)
        self.assertEqual(ev1.get_fingerprint()["evidence_schema_version"], EVIDENCE_SCHEMA_VERSION)

    def test_invariance_to_dictionary_key_permutation(self):
        """Assert deterministic serialization sorts keys and produces identical digest regardless of dict order."""
        ev = make_standard_canonical_evidence()
        canonical_json_1 = ev.to_canonical_json()

        # Build dict with intentionally scrambled top-level insertion order
        raw_dict = ev.to_dict()
        keys_scrambled = sorted(list(raw_dict.keys()), reverse=True)
        scrambled_dict = {k: raw_dict[k] for k in keys_scrambled}

        canonical_json_2 = json.dumps(scrambled_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

        h1 = hashlib.sha256(canonical_json_1.encode("utf-8")).hexdigest()
        h2 = hashlib.sha256(canonical_json_2.encode("utf-8")).hexdigest()

        self.assertEqual(h1, h2)

    def test_invariance_to_volatile_runtime_metadata(self):
        """Assert volatile runtime fields (routed_at timestamp, request time, latency) are excluded from digest."""
        ev = make_standard_canonical_evidence()
        baseline_hash = ev.compute_evidence_hash()

        # Check that CanonicalRouting dictionary does NOT contain routed_at
        routing_dict = ev.routing.to_dict()
        self.assertNotIn("routed_at", routing_dict)

        # Re-compute hash after simulated delay; must remain identical
        import time
        time.sleep(0.001)
        self.assertEqual(ev.compute_evidence_hash(), baseline_hash)

    def test_sensitivity_to_command_changes(self):
        """Assert modifying command text alters the evidence digest."""
        ev_orig = make_standard_canonical_evidence()
        h_orig = ev_orig.compute_evidence_hash()

        modified_cmds = [
            CanonicalCommand(
                event_id="cmd-evt-001",
                timestamp="2026-10-09T12:00:01Z",
                command="cat /etc/shadow",  # Changed from whoami
                arguments="",
                exit_code=0,
                category="recon",
            ),
            CanonicalCommand(
                event_id="cmd-evt-002",
                timestamp="2026-10-09T12:00:05Z",
                command="uname -a",
                arguments="",
                exit_code=0,
                category="recon",
            ),
        ]
        ev_mod = make_standard_canonical_evidence(commands=modified_cmds)
        h_mod = ev_mod.compute_evidence_hash()

        self.assertNotEqual(h_orig, h_mod)

    def test_sensitivity_to_command_chronological_order(self):
        """Assert swapping chronological order of commands alters the evidence digest."""
        cmds_order_1 = [
            CanonicalCommand(event_id="e1", timestamp="2026-10-09T12:00:01Z", command="whoami", arguments="", exit_code=0, category="recon"),
            CanonicalCommand(event_id="e2", timestamp="2026-10-09T12:00:05Z", command="pwd", arguments="", exit_code=0, category="recon"),
        ]
        cmds_order_2 = [
            CanonicalCommand(event_id="e2", timestamp="2026-10-09T12:00:05Z", command="pwd", arguments="", exit_code=0, category="recon"),
            CanonicalCommand(event_id="e1", timestamp="2026-10-09T12:00:01Z", command="whoami", arguments="", exit_code=0, category="recon"),
        ]

        ev1 = make_standard_canonical_evidence(commands=cmds_order_1)
        ev2 = make_standard_canonical_evidence(commands=cmds_order_2)

        self.assertNotEqual(ev1.compute_evidence_hash(), ev2.compute_evidence_hash())

    def test_sensitivity_to_command_addition_or_removal(self):
        """Assert adding or removing a command alters the evidence digest."""
        ev_2cmds = make_standard_canonical_evidence()
        ev_3cmds = make_standard_canonical_evidence(commands=ev_2cmds.commands + [
            CanonicalCommand(event_id="e3", timestamp="2026-10-09T12:00:10Z", command="id", arguments="", exit_code=0, category="recon")
        ])

        self.assertNotEqual(ev_2cmds.compute_evidence_hash(), ev_3cmds.compute_evidence_hash())

    def test_sensitivity_to_auth_outcome(self):
        """Assert changing auth outcome alters the evidence digest."""
        ev_acc = make_standard_canonical_evidence(auth_outcome="accepted")
        ev_rej = make_standard_canonical_evidence(auth_outcome="rejected")

        self.assertNotEqual(ev_acc.compute_evidence_hash(), ev_rej.compute_evidence_hash())

    def test_sensitivity_to_deterministic_severity(self):
        """Assert changing deterministic severity level alters the evidence digest."""
        ev_med = make_standard_canonical_evidence(severity="MEDIUM")
        ev_high = make_standard_canonical_evidence(severity="HIGH")

        self.assertNotEqual(ev_med.compute_evidence_hash(), ev_high.compute_evidence_hash())

    def test_sensitivity_to_bcs_score(self):
        """Assert changing BCS score alters the evidence digest."""
        ev_bcs1 = make_standard_canonical_evidence(bcs_score=4.20)
        ev_bcs2 = make_standard_canonical_evidence(bcs_score=5.50)

        self.assertNotEqual(ev_bcs1.compute_evidence_hash(), ev_bcs2.compute_evidence_hash())

    def test_sensitivity_to_har_routing(self):
        """Assert changing HAR routing tier alters the evidence digest."""
        ev_local = make_standard_canonical_evidence(tier="LOCAL_LLM")
        ev_cloud = make_standard_canonical_evidence(tier="CLOUD_LLM")

        self.assertNotEqual(ev_local.compute_evidence_hash(), ev_cloud.compute_evidence_hash())

    def test_command_duplication_invariance(self):
        """Assert replayed duplicate command rows with identical event_id produce identical canonical evidence."""
        single_cmd = {"event_id": "evt-cmd-100", "timestamp": "2026-10-09T10:00:00Z", "command": "id", "exit_code": 0}
        replayed_cmds = [copy.deepcopy(single_cmd) for _ in range(50)]

        session_meta = {"session_id": "sess-dedup-1", "start_time": "2026-10-09T10:00:00Z"}
        ev_single = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=[],
            cmd_rows=[single_cmd],
            assessment_data={"threat_score": 20},
            mitre_techniques=[],
            bcs_result=1.05,
            routing_result={"analysis_tier": "RULE_BASED"},
        )

        ev_replayed = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=[],
            cmd_rows=replayed_cmds,
            assessment_data={"threat_score": 20},
            mitre_techniques=[],
            bcs_result=1.05,
            routing_result={"analysis_tier": "RULE_BASED"},
        )

        self.assertEqual(len(ev_single.commands), 1)
        self.assertEqual(len(ev_replayed.commands), 1)
        self.assertEqual(ev_single.compute_evidence_hash(), ev_replayed.compute_evidence_hash())

    def test_auth_duplication_invariance(self):
        """Assert replayed duplicate authentication rows produce identical canonical evidence and attempt count."""
        single_auth = {"event_id": "auth-evt-99", "timestamp": "2026-10-09T10:00:00Z", "username": "root", "success": False}
        replayed_auth = [copy.deepcopy(single_auth) for _ in range(100)]

        session_meta = {"session_id": "sess-auth-dedup-1", "start_time": "2026-10-09T10:00:00Z"}
        ev_single = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=[single_auth],
            cmd_rows=[],
            assessment_data={"threat_score": 10},
            mitre_techniques=[],
            bcs_result=0.50,
            routing_result={"analysis_tier": "RULE_BASED"},
        )

        ev_replayed = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=replayed_auth,
            cmd_rows=[],
            assessment_data={"threat_score": 10},
            mitre_techniques=[],
            bcs_result=0.50,
            routing_result={"analysis_tier": "RULE_BASED"},
        )

        self.assertEqual(ev_single.authentication.attempt_count, 1)
        self.assertEqual(ev_replayed.authentication.attempt_count, 1)
        self.assertEqual(ev_single.compute_evidence_hash(), ev_replayed.compute_evidence_hash())

    def test_strict_secret_exclusion_in_analysis_view(self):
        """Assert AnalysisEvidenceView contains zero plaintext passwords, API keys, or database credentials."""
        ev = make_standard_canonical_evidence()
        view = create_analysis_evidence_view(ev)
        view_dict = view.to_dict()
        view_json_str = json.dumps(view_dict).lower()

        # Assert no sensitive fields
        self.assertNotIn("password", view_json_str)
        self.assertNotIn("secret_key", view_json_str)
        self.assertNotIn("gemini_api_key", view_json_str)
        self.assertNotIn("clickhouse_password", view_json_str)
        self.assertNotIn("postgres_password", view_json_str)

        # Test assert_no_secrets raises SecurityError when secret is injected
        with patch.dict(os.environ, {"GEMINI_API_KEY": "AIzaSySecretApiKey123456789"}):
            tainted_view = create_analysis_evidence_view(ev)
            # Normal view does not leak it
            tainted_view.assert_no_secrets()

            # Tamper by injecting key into deterministic_intent
            tainted_view.deterministic_intent = "Attacker used AIzaSySecretApiKey123456789"
            with self.assertRaises(SecurityError):
                tainted_view.assert_no_secrets()

    def test_staleness_detection_helper(self):
        """Assert compare_analysis_evidence_hash identifies CURRENT vs STALE states deterministically."""
        current_hash = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        old_hash = "1111111111111111111111111111111111111111111111111111111111111111"

        # Matching hash
        self.assertEqual(compare_analysis_evidence_hash(current_hash, current_hash), "CURRENT")
        self.assertEqual(compare_analysis_evidence_hash(current_hash.upper(), current_hash), "CURRENT")

        # Stale hash
        self.assertEqual(compare_analysis_evidence_hash(old_hash, current_hash), "STALE")
        self.assertEqual(compare_analysis_evidence_hash(None, current_hash), "STALE")
        self.assertEqual(compare_analysis_evidence_hash("", current_hash), "STALE")

    def test_story_a_reproducibility(self):
        """
        Story A Reproducibility Test:
        Reconstruct Story A (9707d005efc0) canonical evidence twice independently.
        Assert hash_run_1 == hash_run_2.
        Then tamper with 1 command in memory only; assert modified_hash != original_hash.
        """
        story_a_session = {
            "session_id": "9707d005efc0",
            "start_time": "2026-09-06T06:36:42Z",
            "end_time": "2026-09-06T06:36:48Z",
            "duration_seconds": 6,
            "protocol": "ssh",
            "shell_status": "interactive",
            "auth_outcome": "accepted",
            "username": "root",
        }
        story_a_commands = [
            {"event_id": "cmd-1", "timestamp": "2026-09-06T06:36:43Z", "command": "whoami", "arguments": "", "exit_code": 0},
            {"event_id": "cmd-2", "timestamp": "2026-09-06T06:36:44Z", "command": "pwd", "arguments": "", "exit_code": 0},
            {"event_id": "cmd-3", "timestamp": "2026-09-06T06:36:45Z", "command": "uname -a", "arguments": "", "exit_code": 0},
            {"event_id": "cmd-4", "timestamp": "2026-09-06T06:36:46Z", "command": "cat /etc/issue", "arguments": "", "exit_code": 0},
            {"event_id": "cmd-5", "timestamp": "2026-09-06T06:36:47Z", "command": "exit", "arguments": "", "exit_code": 0},
        ]
        story_a_assessment = {"threat_score": 45, "skill_level": 2, "intent": "System Discovery", "verified_severity": "MEDIUM"}
        story_a_mitre = [{"technique_id": "T1082", "name": "System Information Discovery", "tactic": "Discovery"}]
        story_a_bcs = 1.05
        story_a_routing = {"analysis_tier": "RULE_BASED", "provider": "rule_engine"}

        # Independent Run 1
        ev_run_1 = build_canonical_forensic_evidence(
            session_data=story_a_session,
            auth_rows=[{"username": "root", "success": True}],
            cmd_rows=story_a_commands,
            assessment_data=story_a_assessment,
            mitre_techniques=story_a_mitre,
            bcs_result=story_a_bcs,
            routing_result=story_a_routing,
        )
        hash_run_1 = ev_run_1.compute_evidence_hash()

        # Independent Run 2
        ev_run_2 = build_canonical_forensic_evidence(
            session_data=copy.deepcopy(story_a_session),
            auth_rows=[{"username": "root", "success": True}],
            cmd_rows=copy.deepcopy(story_a_commands),
            assessment_data=copy.deepcopy(story_a_assessment),
            mitre_techniques=copy.deepcopy(story_a_mitre),
            bcs_result=story_a_bcs,
            routing_result=copy.deepcopy(story_a_routing),
        )
        hash_run_2 = ev_run_2.compute_evidence_hash()

        # Assert perfect reproducibility
        self.assertEqual(hash_run_1, hash_run_2)

        # In-memory tampering: modify command 2 in copy
        tampered_commands = copy.deepcopy(story_a_commands)
        tampered_commands[1]["command"] = "cat /etc/shadow"

        ev_tampered = build_canonical_forensic_evidence(
            session_data=story_a_session,
            auth_rows=[{"username": "root", "success": True}],
            cmd_rows=tampered_commands,
            assessment_data=story_a_assessment,
            mitre_techniques=story_a_mitre,
            bcs_result=story_a_bcs,
            routing_result=story_a_routing,
        )
        tampered_hash = ev_tampered.compute_evidence_hash()

        self.assertNotEqual(hash_run_1, tampered_hash)

    async def test_execution_result_linkage_carries_evidence_hash(self):
        """Assert AnalysisExecutionResult strictly carries evidence_hash across RULE_BASED and CLOUD_LLM."""
        ev = make_standard_canonical_evidence(tier="RULE_BASED")
        expected_hash = ev.compute_evidence_hash()

        # Execute RULE_BASED
        res_rule = await execute_session_analysis(canonical_evidence=ev)
        self.assertEqual(res_rule.evidence_hash, expected_hash)
        self.assertEqual(res_rule.evidence_schema_version, EVIDENCE_SCHEMA_VERSION)
        self.assertEqual(res_rule.analysis_evidence_version, ANALYSIS_EVIDENCE_VERSION)

        # Execute CLOUD_LLM (Pending)
        ev_cloud = make_standard_canonical_evidence(tier="CLOUD_LLM")
        res_cloud = await execute_session_analysis(canonical_evidence=ev_cloud)
        self.assertEqual(res_cloud.status, "CLOUD_EXECUTION_PENDING")
        self.assertEqual(res_cloud.evidence_hash, ev_cloud.compute_evidence_hash())

    async def test_rest_endpoint_evidence_integrity(self):
        """Assert GET /sessions/{id}/evidence-integrity returns expected contract schema."""
        from backend.api import main as api_main
        mock_case_file = {
            "session": {"session_id": "test-sess-99", "start_time": "2026-10-09T00:00:00Z"},
            "commands": [{"command": "whoami"}],
            "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
            "analysis_evidence_version": ANALYSIS_EVIDENCE_VERSION,
            "evidence_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "scoring_version": "bcs-v1.1",
            "analysis_routing": {"routing_version": "har-v1"},
        }

        with patch.object(api_main, "get_session_case_file", AsyncMock(return_value=mock_case_file)):
            resp = await api_main.get_session_evidence_integrity("test-sess-99")
            self.assertEqual(resp["session_id"], "test-sess-99")
            self.assertEqual(resp["evidence_schema_version"], EVIDENCE_SCHEMA_VERSION)
            self.assertEqual(resp["analysis_evidence_version"], ANALYSIS_EVIDENCE_VERSION)
            self.assertEqual(resp["hash_algorithm"], HASH_ALGORITHM)
            self.assertEqual(resp["evidence_hash"], "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
            self.assertEqual(resp["command_count"], 1)
            self.assertEqual(resp["bcs_version"], "bcs-v1.1")
            self.assertEqual(resp["routing_version"], "har-v1")


if __name__ == "__main__":
    unittest.main()
