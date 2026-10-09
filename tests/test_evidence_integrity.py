"""
Test Suite for Dual-Digest Forensic Boundary & Evidence Integrity Layer
Phase 4A — Dual-Digest Forensic Boundary Hardening (cfe-v1.1, acx-v1, aev-v1.1)

Tests:
1. Fingerprint Boundary: Identical session facts -> identical forensic_evidence_hash (cfe-v1.1).
2. Deterministic Serialization: Key permutation invariance across both forensic and context layers.
3. Invariance to Volatile Runtime Metadata: Changing request timestamp, routed_at, latency -> both hashes identical.
4. Matrix Case A: Reordering commands chronologically -> alters BOTH forensic_evidence_hash and analysis_context_hash.
5. Matrix Case B: Modifying command text -> alters BOTH forensic_evidence_hash and analysis_context_hash.
6. Matrix Case C: Replaying duplicate commands (same event_id) -> BOTH hashes identical (deduplication invariance).
7. Matrix Case D: Modifying authentication outcome -> alters BOTH forensic_evidence_hash and analysis_context_hash.
8. Matrix Case E: Auth deduplication invariance -> replaying duplicate auth rows leaves BOTH hashes identical.
9. Matrix Case F: Modifying deterministic severity/threat score -> leaves forensic_evidence_hash UNCHANGED; alters analysis_context_hash.
10. Matrix Case G: Modifying BCS score/factors -> leaves forensic_evidence_hash UNCHANGED; alters analysis_context_hash.
11. Matrix Case H: Modifying HAR routing tier/thresholds -> leaves forensic_evidence_hash UNCHANGED; alters analysis_context_hash.
12. Value-Aware Secret Sanitization: Commands referencing secret filenames (e.g. cat ~/.ssh/id_rsa) are preserved in telemetry;
    actual PEM private keys in arguments are sanitized to [REDACTED_PRIVATE_KEY_MATERIAL]; assert_no_secrets detects leaked keys.
13. Staleness Detection: check_evidence_staleness verifies CURRENT, EVIDENCE_STALE, CONTEXT_STALE, MISSING_REFERENCE.
14. Story A (9707d005efc0) Dual-Hash Verification: Independent runs produce identical dual hashes;
    tampering with command alters both hashes; tampering with BCS/HAR alters only analysis_context_hash.
15. Execution Result Linkage: AnalysisExecutionResult strictly carries both forensic_evidence_hash and analysis_context_hash.
16. REST API Endpoint: GET /sessions/{id}/evidence-integrity returns expected dual-digest contract schema.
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
    CanonicalProvenance,
    CanonicalAnalysisContext,
    CanonicalAssessment,
    CanonicalBehavioralComplexity,
    CanonicalRouting,
    AnalysisEvidenceView,
    create_analysis_evidence_view,
    build_canonical_forensic_evidence,
    build_canonical_analysis_context,
    check_evidence_staleness,
    compare_analysis_evidence_hash,
    SecurityError,
    EVIDENCE_SCHEMA_VERSION,
    ANALYSIS_CONTEXT_VERSION,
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
    commands=None,
    auth_outcome="accepted",
):
    """Helper creating a baseline CanonicalForensicEvidence (cfe-v1.1) object."""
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
            credential_redacted=False,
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
        provenance=CanonicalProvenance(
            sensor_id="cowrie-sensor-1",
        ),
    )


def make_standard_canonical_context(
    forensic_hash="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    severity="MEDIUM",
    threat_score=55,
    bcs_score=4.20,
    tier="LOCAL_LLM",
):
    """Helper creating a baseline CanonicalAnalysisContext (acx-v1) object."""
    return CanonicalAnalysisContext(
        context_schema_version=ANALYSIS_CONTEXT_VERSION,
        forensic_evidence_hash=forensic_hash,
        deterministic_assessment=CanonicalAssessment(
            intent="Host and Environment Reconnaissance",
            threat_score=threat_score,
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
    )


class TestEvidenceIntegrity(unittest.IsolatedAsyncioTestCase):
    """Exhaustive test suite for forensic evidence canonicalization and dual-digest integrity."""

    def test_fingerprint_boundary_same_evidence_same_hash(self):
        """Assert identical canonical evidence produces identical SHA-256 fingerprint."""
        ev1 = make_standard_canonical_evidence()
        ev2 = make_standard_canonical_evidence()

        h1 = ev1.compute_forensic_evidence_hash()
        h2 = ev2.compute_forensic_evidence_hash()

        self.assertEqual(len(h1), 64)
        self.assertEqual(h1, h2)
        self.assertEqual(ev1.get_fingerprint()["forensic_evidence_hash"], h1)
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
        baseline_forensic_hash = ev.compute_forensic_evidence_hash()
        ctx = make_standard_canonical_context(forensic_hash=baseline_forensic_hash)
        baseline_context_hash = ctx.compute_analysis_context_hash()

        # Check that CanonicalRouting dictionary does NOT contain routed_at
        routing_dict = ctx.routing.to_dict()
        self.assertNotIn("routed_at", routing_dict)
        self.assertNotIn("latency_ms", routing_dict)

        # Re-compute hashes after simulated delay; must remain identical
        import time
        time.sleep(0.001)
        self.assertEqual(ev.compute_forensic_evidence_hash(), baseline_forensic_hash)
        self.assertEqual(ctx.compute_analysis_context_hash(), baseline_context_hash)

    # -------------------------------------------------------------------------
    # DUAL-HASH INVARIANCE & SENSITIVITY MATRIX (Part J)
    # -------------------------------------------------------------------------

    def test_matrix_case_a_command_chronological_reorder(self):
        """Case A: Reordering commands chronologically alters BOTH forensic_evidence_hash and analysis_context_hash."""
        cmds_1 = [
            CanonicalCommand(event_id="e1", timestamp="2026-10-09T12:00:01Z", command="whoami", arguments="", exit_code=0, category="recon"),
            CanonicalCommand(event_id="e2", timestamp="2026-10-09T12:00:05Z", command="pwd", arguments="", exit_code=0, category="recon"),
        ]
        cmds_2 = [
            CanonicalCommand(event_id="e2", timestamp="2026-10-09T12:00:01Z", command="pwd", arguments="", exit_code=0, category="recon"),
            CanonicalCommand(event_id="e1", timestamp="2026-10-09T12:00:05Z", command="whoami", arguments="", exit_code=0, category="recon"),
        ]
        ev1 = make_standard_canonical_evidence(commands=cmds_1)
        ev2 = make_standard_canonical_evidence(commands=cmds_2)

        f_hash1 = ev1.compute_forensic_evidence_hash()
        f_hash2 = ev2.compute_forensic_evidence_hash()
        self.assertNotEqual(f_hash1, f_hash2)

        ctx1 = make_standard_canonical_context(forensic_hash=f_hash1)
        ctx2 = make_standard_canonical_context(forensic_hash=f_hash2)
        self.assertNotEqual(ctx1.compute_analysis_context_hash(), ctx2.compute_analysis_context_hash())

    def test_matrix_case_b_command_modification(self):
        """Case B: Modifying command text alters BOTH forensic_evidence_hash and analysis_context_hash."""
        ev1 = make_standard_canonical_evidence()
        f_hash1 = ev1.compute_forensic_evidence_hash()

        modified_cmds = [
            CanonicalCommand(event_id="cmd-evt-001", timestamp="2026-10-09T12:00:01Z", command="cat /etc/shadow", arguments="", exit_code=0, category="recon"),
            CanonicalCommand(event_id="cmd-evt-002", timestamp="2026-10-09T12:00:05Z", command="uname -a", arguments="", exit_code=0, category="recon"),
        ]
        ev2 = make_standard_canonical_evidence(commands=modified_cmds)
        f_hash2 = ev2.compute_forensic_evidence_hash()

        self.assertNotEqual(f_hash1, f_hash2)

        ctx1 = make_standard_canonical_context(forensic_hash=f_hash1)
        ctx2 = make_standard_canonical_context(forensic_hash=f_hash2)
        self.assertNotEqual(ctx1.compute_analysis_context_hash(), ctx2.compute_analysis_context_hash())

    def test_sensitivity_to_command_addition_or_removal(self):
        """Assert adding or removing a command alters both forensic and context hashes."""
        ev_2cmds = make_standard_canonical_evidence()
        f_hash_2 = ev_2cmds.compute_forensic_evidence_hash()

        ev_3cmds = make_standard_canonical_evidence(commands=ev_2cmds.commands + [
            CanonicalCommand(event_id="cmd-evt-003", timestamp="2026-10-09T12:00:10Z", command="id", arguments="", exit_code=0, category="recon")
        ])
        f_hash_3 = ev_3cmds.compute_forensic_evidence_hash()

        self.assertNotEqual(f_hash_2, f_hash_3)
        ctx_2 = make_standard_canonical_context(forensic_hash=f_hash_2)
        ctx_3 = make_standard_canonical_context(forensic_hash=f_hash_3)
        self.assertNotEqual(ctx_2.compute_analysis_context_hash(), ctx_3.compute_analysis_context_hash())

    def test_matrix_case_c_command_duplication_invariance(self):
        """Case C: Replaying duplicate commands with same event_id produces identical dual hashes."""
        single_cmd = {"event_id": "evt-cmd-100", "timestamp": "2026-10-09T10:00:00Z", "command": "id", "exit_code": 0}
        replayed_cmds = [copy.deepcopy(single_cmd) for _ in range(25)]

        session_meta = {"session_id": "sess-dedup-1", "start_time": "2026-10-09T10:00:00Z"}
        ev_single = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=[],
            cmd_rows=[single_cmd],
        )
        ev_replayed = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=[],
            cmd_rows=replayed_cmds,
        )

        self.assertEqual(len(ev_single.commands), 1)
        self.assertEqual(len(ev_replayed.commands), 1)

        f_hash_single = ev_single.compute_forensic_evidence_hash()
        f_hash_replayed = ev_replayed.compute_forensic_evidence_hash()
        self.assertEqual(f_hash_single, f_hash_replayed)

        ctx_single = build_canonical_analysis_context(
            forensic_evidence_hash=f_hash_single,
            assessment_data={"threat_score": 20, "verified_severity": "LOW"},
            bcs_result=1.05,
            routing_result={"analysis_tier": "RULE_BASED"},
        )
        ctx_replayed = build_canonical_analysis_context(
            forensic_evidence_hash=f_hash_replayed,
            assessment_data={"threat_score": 20, "verified_severity": "LOW"},
            bcs_result=1.05,
            routing_result={"analysis_tier": "RULE_BASED"},
        )
        self.assertEqual(ctx_single.compute_analysis_context_hash(), ctx_replayed.compute_analysis_context_hash())

    def test_matrix_case_d_auth_outcome_change(self):
        """Case D: Modifying authentication outcome alters BOTH forensic_evidence_hash and analysis_context_hash."""
        ev_acc = make_standard_canonical_evidence(auth_outcome="accepted")
        ev_rej = make_standard_canonical_evidence(auth_outcome="rejected")

        f_hash_acc = ev_acc.compute_forensic_evidence_hash()
        f_hash_rej = ev_rej.compute_forensic_evidence_hash()
        self.assertNotEqual(f_hash_acc, f_hash_rej)

        ctx_acc = make_standard_canonical_context(forensic_hash=f_hash_acc)
        ctx_rej = make_standard_canonical_context(forensic_hash=f_hash_rej)
        self.assertNotEqual(ctx_acc.compute_analysis_context_hash(), ctx_rej.compute_analysis_context_hash())

    def test_matrix_case_e_auth_duplication_invariance(self):
        """Case E: Replayed duplicate auth rows produce identical dual hashes and attempt count."""
        single_auth = {"event_id": "auth-evt-99", "timestamp": "2026-10-09T10:00:00Z", "username": "root", "success": False}
        replayed_auth = [copy.deepcopy(single_auth) for _ in range(50)]

        session_meta = {"session_id": "sess-auth-dedup-1", "start_time": "2026-10-09T10:00:00Z"}
        ev_single = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=[single_auth],
            cmd_rows=[],
        )
        ev_replayed = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=replayed_auth,
            cmd_rows=[],
        )

        self.assertEqual(ev_single.authentication.attempt_count, 1)
        self.assertEqual(ev_replayed.authentication.attempt_count, 1)
        self.assertEqual(ev_single.compute_forensic_evidence_hash(), ev_replayed.compute_forensic_evidence_hash())

    def test_matrix_case_f_deterministic_severity_alteration(self):
        """
        Case F: Modifying deterministic severity / threat score leaves forensic_evidence_hash UNCHANGED
        while altering analysis_context_hash.
        """
        ev = make_standard_canonical_evidence()
        f_hash = ev.compute_forensic_evidence_hash()

        ctx_med = make_standard_canonical_context(forensic_hash=f_hash, severity="MEDIUM", threat_score=50)
        ctx_high = make_standard_canonical_context(forensic_hash=f_hash, severity="HIGH", threat_score=80)

        # Forensic evidence is unchanged
        self.assertEqual(ctx_med.forensic_evidence_hash, ctx_high.forensic_evidence_hash)
        self.assertEqual(ev.compute_forensic_evidence_hash(), f_hash)

        # Analysis context must differ
        self.assertNotEqual(ctx_med.compute_analysis_context_hash(), ctx_high.compute_analysis_context_hash())

    def test_matrix_case_g_bcs_score_alteration(self):
        """
        Case G: Modifying BCS score / factor breakdown leaves forensic_evidence_hash UNCHANGED
        while altering analysis_context_hash.
        """
        ev = make_standard_canonical_evidence()
        f_hash = ev.compute_forensic_evidence_hash()

        ctx_bcs1 = make_standard_canonical_context(forensic_hash=f_hash, bcs_score=4.20)
        ctx_bcs2 = make_standard_canonical_context(forensic_hash=f_hash, bcs_score=5.50)

        # Forensic evidence is unchanged
        self.assertEqual(ev.compute_forensic_evidence_hash(), f_hash)

        # Analysis context must differ
        self.assertNotEqual(ctx_bcs1.compute_analysis_context_hash(), ctx_bcs2.compute_analysis_context_hash())

    def test_matrix_case_h_har_routing_alteration(self):
        """
        Case H: Modifying HAR routing tier / thresholds leaves forensic_evidence_hash UNCHANGED
        while altering analysis_context_hash.
        """
        ev = make_standard_canonical_evidence()
        f_hash = ev.compute_forensic_evidence_hash()

        ctx_local = make_standard_canonical_context(forensic_hash=f_hash, tier="LOCAL_LLM")
        ctx_cloud = make_standard_canonical_context(forensic_hash=f_hash, tier="CLOUD_LLM")

        # Forensic evidence is unchanged
        self.assertEqual(ev.compute_forensic_evidence_hash(), f_hash)

        # Analysis context must differ
        self.assertNotEqual(ctx_local.compute_analysis_context_hash(), ctx_cloud.compute_analysis_context_hash())

    # -------------------------------------------------------------------------
    # VALUE-AWARE SECRET SANITIZATION (Part I)
    # -------------------------------------------------------------------------

    def test_value_aware_secret_sanitization(self):
        """
        Assert commands referencing sensitive files (cat ~/.ssh/id_rsa, find / -name id_rsa)
        are preserved as behavioral telemetry in command_sequence, but actual PEM key blocks
        and credentials are sanitized and never leaked to AnalysisEvidenceView.
        """
        recon_cmd_rsa = {"event_id": "c1", "timestamp": "2026-10-09T10:00:00Z", "command": "cat ~/.ssh/id_rsa", "arguments": "", "exit_code": 1}
        recon_find_rsa = {"event_id": "c2", "timestamp": "2026-10-09T10:00:01Z", "command": "find", "arguments": "/ -name id_rsa", "exit_code": 0}
        recon_echo_key = {"event_id": "c3", "timestamp": "2026-10-09T10:00:02Z", "command": "echo $GEMINI_API_KEY", "arguments": "", "exit_code": 0}

        pem_block = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...\n-----END RSA PRIVATE KEY-----"
        leak_cmd = {"event_id": "c4", "timestamp": "2026-10-09T10:00:03Z", "command": "echo", "arguments": pem_block, "exit_code": 0}

        session_meta = {"session_id": "sess-secret-sanitization", "start_time": "2026-10-09T10:00:00Z"}
        ev = build_canonical_forensic_evidence(
            session_data=session_meta,
            auth_rows=[{"username": "root", "password": "supersecretpassword123", "success": False}],
            cmd_rows=[recon_cmd_rsa, recon_find_rsa, recon_echo_key, leak_cmd],
        )

        # Verify command 1, 2, 3 preserved verbatim
        self.assertEqual(ev.commands[0].command, "cat ~/.ssh/id_rsa")
        self.assertEqual(ev.commands[1].arguments, "/ -name id_rsa")
        self.assertEqual(ev.commands[2].command, "echo $GEMINI_API_KEY")

        # Verify PEM block in command 4 was sanitized
        self.assertNotIn("MIIEowIBAAKCAQEA0", ev.commands[3].arguments)
        self.assertEqual(ev.commands[3].arguments, "[REDACTED_PRIVATE_KEY_MATERIAL]")
        self.assertTrue(ev.commands[3].sensitive_content_observed)

        # Build analysis context and evidence view
        f_hash = ev.compute_forensic_evidence_hash()
        ctx = build_canonical_analysis_context(
            forensic_evidence_hash=f_hash,
            assessment_data={"threat_score": 40, "verified_severity": "LOW"},
            bcs_result=2.50,
            routing_result={"analysis_tier": "RULE_BASED"},
        )
        view = create_analysis_evidence_view(ev, ctx)
        view_dict = view.to_dict()

        # Telemetry retains the command names
        cmds_text = " ".join(c["command"] for c in view_dict["command_sequence"])
        self.assertIn("cat ~/.ssh/id_rsa", cmds_text)
        self.assertIn("echo $GEMINI_API_KEY", cmds_text)

        # Assert no plaintext password in the view
        view_json_str = json.dumps(view_dict).lower()
        self.assertNotIn("supersecretpassword123", view_json_str)

        # Verify view passes assert_no_secrets
        view.assert_no_secrets()

        # Verify assert_no_secrets detects leaked secret key from environment
        with patch.dict(os.environ, {"GEMINI_API_KEY": "AIzaSySecretApiKey999999999"}):
            view.assert_no_secrets()  # Baseline view doesn't leak it
            view.deterministic_intent = "Attacker used AIzaSySecretApiKey999999999"
            with self.assertRaises(SecurityError):
                view.assert_no_secrets()

    # -------------------------------------------------------------------------
    # STALENESS DETECTION (Part L)
    # -------------------------------------------------------------------------

    def test_staleness_detection_semantics(self):
        """Assert check_evidence_staleness accurately distinguishes all 4 states."""
        f_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        c_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

        diff_f_hash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        diff_c_hash = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

        # 1. CURRENT
        self.assertEqual(check_evidence_staleness(f_hash, f_hash, c_hash, c_hash), "CURRENT")
        self.assertEqual(check_evidence_staleness(f_hash.upper(), f_hash, c_hash.upper(), c_hash), "CURRENT")

        # 2. EVIDENCE_STALE (forensic evidence changed)
        self.assertEqual(check_evidence_staleness(diff_f_hash, f_hash, c_hash, c_hash), "EVIDENCE_STALE")

        # 3. CONTEXT_STALE (forensic evidence matches, but analysis context changed)
        self.assertEqual(check_evidence_staleness(f_hash, f_hash, diff_c_hash, c_hash), "CONTEXT_STALE")

        # 4. MISSING_REFERENCE
        self.assertEqual(check_evidence_staleness(None, f_hash, c_hash, c_hash), "MISSING_REFERENCE")
        self.assertEqual(check_evidence_staleness(f_hash, f_hash, None, c_hash), "MISSING_REFERENCE")
        self.assertEqual(check_evidence_staleness("", f_hash, c_hash, c_hash), "MISSING_REFERENCE")

        # Backward compatibility wrapper
        self.assertEqual(compare_analysis_evidence_hash(f_hash, f_hash), "CURRENT")
        self.assertEqual(compare_analysis_evidence_hash(diff_f_hash, f_hash), "STALE")

    # -------------------------------------------------------------------------
    # STORY A DUAL RECONSTRUCTION & VERIFICATION (Part M)
    # -------------------------------------------------------------------------

    def test_story_a_dual_reproducibility(self):
        """
        Story A Dual Reproducibility Test:
        Reconstruct Story A fixture twice independently.
        (Note: Story A's full authoritative 17-command telemetry calculates BCS = 7.99 / HIGH / CLOUD_LLM;
         here, a synthetic 5-command test fixture is used to test hash invariance and in-memory mutation).
        Assert forensic_hash_1 == forensic_hash_2 AND context_hash_1 == context_hash_2.
        Tamper with command in memory -> changes BOTH hashes.
        Tamper with BCS in memory -> changes ONLY analysis_context_hash.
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
        ev_1 = build_canonical_forensic_evidence(
            session_data=story_a_session,
            auth_rows=[{"username": "root", "success": True}],
            cmd_rows=story_a_commands,
            assessment_data=story_a_assessment,
            mitre_techniques=story_a_mitre,
        )
        f_hash_1 = ev_1.compute_forensic_evidence_hash()
        ctx_1 = build_canonical_analysis_context(
            forensic_evidence_hash=f_hash_1,
            assessment_data=story_a_assessment,
            bcs_result=story_a_bcs,
            routing_result=story_a_routing,
        )
        c_hash_1 = ctx_1.compute_analysis_context_hash()

        # Independent Run 2
        ev_2 = build_canonical_forensic_evidence(
            session_data=copy.deepcopy(story_a_session),
            auth_rows=[{"username": "root", "success": True}],
            cmd_rows=copy.deepcopy(story_a_commands),
            assessment_data=copy.deepcopy(story_a_assessment),
            mitre_techniques=copy.deepcopy(story_a_mitre),
        )
        f_hash_2 = ev_2.compute_forensic_evidence_hash()
        ctx_2 = build_canonical_analysis_context(
            forensic_evidence_hash=f_hash_2,
            assessment_data=copy.deepcopy(story_a_assessment),
            bcs_result=story_a_bcs,
            routing_result=copy.deepcopy(story_a_routing),
        )
        c_hash_2 = ctx_2.compute_analysis_context_hash()

        # Assert perfect dual-hash reproducibility
        self.assertEqual(f_hash_1, f_hash_2)
        self.assertEqual(c_hash_1, c_hash_2)

        # In-memory command tampering: modify command 2
        tampered_commands = copy.deepcopy(story_a_commands)
        tampered_commands[1]["command"] = "cat /etc/shadow"
        ev_cmd_tampered = build_canonical_forensic_evidence(
            session_data=story_a_session,
            auth_rows=[{"username": "root", "success": True}],
            cmd_rows=tampered_commands,
            assessment_data=story_a_assessment,
            mitre_techniques=story_a_mitre,
        )
        f_hash_tampered = ev_cmd_tampered.compute_forensic_evidence_hash()
        ctx_cmd_tampered = build_canonical_analysis_context(
            forensic_evidence_hash=f_hash_tampered,
            assessment_data=story_a_assessment,
            bcs_result=story_a_bcs,
            routing_result=story_a_routing,
        )
        c_hash_tampered = ctx_cmd_tampered.compute_analysis_context_hash()

        # Command tampering alters BOTH hashes
        self.assertNotEqual(f_hash_1, f_hash_tampered)
        self.assertNotEqual(c_hash_1, c_hash_tampered)

        # In-memory policy tampering: change BCS to 3.80 (LOCAL_LLM)
        ctx_policy_tampered = build_canonical_analysis_context(
            forensic_evidence_hash=f_hash_1,
            assessment_data=story_a_assessment,
            bcs_result=3.80,
            routing_result={"analysis_tier": "LOCAL_LLM", "provider": "ollama"},
        )
        c_hash_policy_tampered = ctx_policy_tampered.compute_analysis_context_hash()

        # Policy tampering leaves forensic evidence hash identical, but alters analysis context hash
        self.assertEqual(ctx_policy_tampered.forensic_evidence_hash, f_hash_1)
        self.assertNotEqual(c_hash_1, c_hash_policy_tampered)

    # -------------------------------------------------------------------------
    # EXECUTION RESULT LINKAGE & API CONTRACT
    # -------------------------------------------------------------------------

    async def test_execution_result_linkage_carries_dual_hashes(self):
        """Assert AnalysisExecutionResult strictly carries both forensic_evidence_hash and analysis_context_hash."""
        ev = make_standard_canonical_evidence()
        f_hash = ev.compute_forensic_evidence_hash()
        ctx_rule = make_standard_canonical_context(forensic_hash=f_hash, tier="RULE_BASED")
        c_hash_rule = ctx_rule.compute_analysis_context_hash()

        # Execute RULE_BASED
        res_rule = await execute_session_analysis(
            canonical_evidence=ev,
            analysis_context=ctx_rule,
        )
        self.assertEqual(res_rule.forensic_evidence_hash, f_hash)
        self.assertEqual(res_rule.analysis_context_hash, c_hash_rule)
        self.assertEqual(res_rule.evidence_schema_version, EVIDENCE_SCHEMA_VERSION)
        self.assertEqual(res_rule.analysis_context_version, ANALYSIS_CONTEXT_VERSION)
        self.assertEqual(res_rule.analysis_evidence_version, ANALYSIS_EVIDENCE_VERSION)

        # Execute CLOUD_LLM (Pending)
        ctx_cloud = make_standard_canonical_context(forensic_hash=f_hash, tier="CLOUD_LLM")
        c_hash_cloud = ctx_cloud.compute_analysis_context_hash()
        res_cloud = await execute_session_analysis(
            canonical_evidence=ev,
            analysis_context=ctx_cloud,
        )
        self.assertEqual(res_cloud.status, "CLOUD_EXECUTION_PENDING")
        self.assertEqual(res_cloud.forensic_evidence_hash, f_hash)
        self.assertEqual(res_cloud.analysis_context_hash, c_hash_cloud)

    async def test_rest_endpoint_evidence_integrity(self):
        """Assert GET /sessions/{id}/evidence-integrity returns expected dual-digest contract schema."""
        from backend.api import main as api_main
        mock_case_file = {
            "session": {"session_id": "test-sess-99", "start_time": "2026-10-09T00:00:00Z"},
            "commands": [{"command": "whoami"}],
            "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
            "analysis_context_version": ANALYSIS_CONTEXT_VERSION,
            "analysis_evidence_version": ANALYSIS_EVIDENCE_VERSION,
            "forensic_evidence_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "analysis_context_hash": "b2c3d4e5f6a10718293a4b5c6d7e8f90b2c3d4e5f6a10718293a4b5c6d7e8f90",
            "scoring_version": "bcs-v1.1",
            "analysis_routing": {"routing_version": "har-v1"},
        }

        with patch.object(api_main, "get_session_case_file", AsyncMock(return_value=mock_case_file)):
            resp = await api_main.get_session_evidence_integrity("test-sess-99")
            self.assertEqual(resp["session_id"], "test-sess-99")
            self.assertEqual(resp["evidence_schema_version"], EVIDENCE_SCHEMA_VERSION)
            self.assertEqual(resp["analysis_context_version"], ANALYSIS_CONTEXT_VERSION)
            self.assertEqual(resp["analysis_evidence_version"], ANALYSIS_EVIDENCE_VERSION)
            self.assertEqual(resp["hash_algorithm"], HASH_ALGORITHM)
            self.assertEqual(resp["forensic_evidence_hash"], "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
            self.assertEqual(resp["analysis_context_hash"], "b2c3d4e5f6a10718293a4b5c6d7e8f90b2c3d4e5f6a10718293a4b5c6d7e8f90")
            self.assertEqual(resp["evidence_hash"], "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
            self.assertEqual(resp["command_count"], 1)
            self.assertEqual(resp["bcs_version"], "bcs-v1.1")
            self.assertEqual(resp["routing_version"], "har-v1")


if __name__ == "__main__":
    unittest.main()
