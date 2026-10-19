# CLOUDDECEPT ARCHITECTURE & COMPONENT MAPPING

## 1. COMPREHENSIVE ARCHITECTURAL PIPELINE

The CloudDecept architecture governs the flow of security observations through progressive trust boundaries, enforcing deterministic authority over selective generative interpretations and closed-loop decoy environment control.

```
Attacker Interaction
        │
        ▼
[Honeypot / Telemetry Sensor (e.g., Cowrie, Container, Cloud API Mock)]
        │ (Raw observational event stream)
        ▼
[Telemetry Collection & Session Reconstruction] (session-recon-v1, norm-v1)
        │
        ▼
[Canonical Forensic Evidence (CFE)] (cfe-v1.1)
  ├── Stable Reconstructed Facts (session boundaries, deduplicated auth, command sequence, event IDs)
  └── Tamper-evident digest: forensic_evidence_hash (SHA-256)
        │
        ├──► [Analysis Context Envelope (ACX)] (acx-v1.1)
        │      └── Binds CFE with policy/thresholds: analysis_context_hash (SHA-256)
        │
        ▼
[Behavioral Complexity Scoring (BCS)] (bcs-v1.1)
  └── Computes scalar score C ∈ [0.0, 10.0] across 7 orthogonal forensic factors
        │
        ▼
[Hierarchical Analysis Router (HAR)] (har-v1)
  └── Selects INITIAL analysis tier:
        ├── BCS < 3.50  ────────► [Tier 1: RULE_BASED] ───────┐
        ├── 3.50 ≤ BCS < 7.50 ──► [Tier 2: LOCAL_LLM]  ──┐    │
        └── BCS ≥ 7.50 ─────────► [Tier 3: CLOUD_LLM]  ──┼┐   │
                                                         ││   │
        ┌────────────────────────────────────────────────┘│   │
        │                                                 │   │
        ▼                                                 ▼   │
[Analysis Evidence View (AEV)] (aev-v1.1)                 │   │
  └── Sanitized model-safe evidence (secrets redacted)    │   │
        │                                                 │   │
        ▼                                                 ▼   │
[Generative Model Execution]                              │   │
  └── Local (e.g. Ollama) or Cloud (e.g. Gemini)          │   │
        │                                                 │   │
        ▼                                                 │   │
[Forensic Output Validator (FOV)] (fov-v1)                │   │
  ├── Validates against protected facts in CFE            │   │
  └── Validation status: VALID | CORRECTED | UNSUPPORTED | REJECTED
        │                                                 │   │
        ▼                                                 │   │
[Cross-Tier Orchestrator (CTO)] (cto-v1) ◄────────────────┘   │
  ├── Evaluates provider timeout, secret errors, FOV status   │
  └── Bounded acyclic fallback: LOCAL ⇄ CLOUD ➔ RULE           │
        │                                                     │
        ▼                                                     │
[Validated Decision State Interface] ◄────────────────────────┘
  └── Strict contract: get_validated_decision_state()
        │
        ▼
[Deterministic Deception Engine (DDE)] (dde-v1)
  ├── Allowlisted Capability Registry (6 capabilities)
  └── Policy matching based on validated intent, MITRE, BCS
        │
        ▼
[Controlled Decoy Environment Adaptation]
  └── In-memory / mock / container decoy alteration (zero live raw execution)
        │
        ▼
[Subsequent Attacker Interaction]
        │
        ▼
(Fresh Telemetry Event Stream ➔ Next Analysis Cycle)
```

---

## 2. DETAILED STAGE-BY-STAGE SUBSYSTEM SPECIFICATIONS

### Stage 1: Honeypot / Telemetry Sensor
- **Input**: Physical network packets, SSH/Telnet sessions, HTTP requests, cloud API probe payloads.
- **Processing**: Interception of attacker interaction inside isolated decoy endpoints.
- **Output**: Structured JSON/syslog events (`cowrie.session.connect`, `cowrie.login.failed`, `cowrie.command.input`, etc.).
- **Technical Purpose**: Capture attacker behavior in an unprivileged, isolated boundary.
- **Execution**: Deterministic network daemon.
- **Trust Boundary**: External untrusted attacker $\to$ Sensor isolation barrier.
- **Implementation Module**: External sensors / Cowrie / `backend/collector/main.py`.
- **Supported Tests**: `tests/test_collector_recovery.py`, `tests/test_event_schemas.py`.
- **Limitations**: Sensor coverage depends on network placement; evasion possible if attacker recognizes honeypot signatures.

### Stage 2: Telemetry Collection & Session Reconstruction
- **Input**: Asynchronous event streams from message queues (e.g., Redis Streams / ClickHouse ingestion buffers).
- **Processing**: Chronological sorting, deduplication of rapid-fire auth attempts, session boundary detection.
- **Output**: Unified session record containing ordered commands, duration, and authentication metadata.
- **Technical Purpose**: Assemble fragmented network packets into coherent forensic session timelines.
- **Execution**: Deterministic stream processing.
- **Trust Boundary**: Ingestion buffer $\to$ Normalized session database.
- **Version Identifier**: `session-recon-v1`, `norm-v1`.
- **Implementation Module**: `backend/schemas/events.py`, `backend/api/evidence_integrity.py`.
- **Supported Tests**: `tests/test_session_state.py`, `tests/test_event_loop_blocking.py`.
- **Limitations**: Dependent on monotonic clock timestamps from sensors; network partitions may delay log forwarding.

### Stage 3: Canonical Forensic Evidence (CFE)
- **Input**: Reconstructed session record.
- **Processing**: Extracts stable, tamper-evident facts into structured dataclasses (`CanonicalSession`, `CanonicalAuthentication`, `CanonicalCommand`, `CanonicalMitreObservation`). Computes `forensic_evidence_hash` via SHA-256 over canonical JSON serialization (excluding volatile runtime timestamps and routing decisions).
- **Output**: `CanonicalForensicEvidence` object + `forensic_evidence_hash`.
- **Technical Purpose**: Establish an authoritative canonical forensic evidence anchor for legal non-repudiation and validation. The cryptographic hash provides tamper-evident identity verification, detecting modification rather than proving the real-world truthfulness of the original sensor observation.
- **Execution**: Deterministic cryptographic hashing and data normalization.
- **Trust Boundary**: Raw session data $\to$ Authoritative canonical forensic evidence.
- **Version Identifier**: `cfe-v1.1`.
- **Implementation Module**: `backend/api/evidence_integrity.py` (`reconstruct_canonical_evidence()`).
- **Supported Tests**: `tests/test_evidence_integrity.py`.
- **Limitations**: CFE captures observed actions only; unobserved out-of-band attacker channels are not represented.

### Stage 4: Analysis Context Envelope (ACX)
- **Input**: CFE, deterministic assessment metadata, active routing policies, and configuration hashes.
- **Processing**: Binds the authoritative `forensic_evidence_hash` to the active analytical configuration. Computes `analysis_context_hash` (SHA-256) over combined evidence and policy parameters.
- **Output**: `CanonicalAnalysisContext` object + `analysis_context_hash`.
- **Technical Purpose**: Differentiate between evidence staleness (`EVIDENCE_STALE`: new attacker commands arrived) and policy/context staleness (`CONTEXT_STALE`: routing thresholds or scoring weights changed).
- **Execution**: Deterministic cryptographic binding.
- **Trust Boundary**: Canonical evidence $\to$ Analytical execution context.
- **Version Identifier**: `acx-v1.1`.
- **Implementation Module**: `backend/api/evidence_integrity.py` (`create_analysis_context()`).
- **Supported Tests**: `tests/test_evidence_integrity.py`.
- **Limitations**: Context hash changes when configuration changes, requiring re-validation of historical analyses if policy shifts.

### Stage 5: Behavioral Complexity Scoring (BCS)
- **Input**: `CanonicalForensicEvidence`.
- **Processing**: Computes 7 orthogonal forensic factor scores:
  1. Command Syntactic Diversity ($W = 1.5$)
  2. MITRE Technique Diversity ($W = 1.5$)
  3. Authentication Velocity & Complexity ($W = 1.0$)
  4. Sensitive File & Host Reconnaissance ($W = 2.0$)
  5. Cloud Identity & Resource Enumeration ($W = 1.5$)
  6. Behavioral Sophistication ($W = 1.0$)
  7. Session Length & Structural Complexity ($W = 1.5$)
  Total theoretical maximum = 10.0. Classifies into descriptive bands: LOW ($\le 3.0$), MODERATE ($> 3.0 \text{ to } 6.0$), HIGH ($> 6.0 \text{ to } 8.0$), VERY HIGH ($> 8.0$).
- **Output**: `BehavioralComplexityResult` (scalar score, factor breakdown, complexity band).
- **Technical Purpose**: Quantify the analytical reasoning required to interpret the session without invoking external AI.
- **Execution**: Deterministic heuristic algorithm.
- **Trust Boundary**: Authoritative canonical evidence $\to$ Numerical complexity metric.
- **Version Identifier**: `bcs-v1.1`.
- **Implementation Module**: `backend/api/behavior_complexity.py` (`compute_behavioral_complexity()`).
- **Supported Tests**: `tests/test_behavioral_complexity.py`.
- **Limitations**: Heuristic weights and regex patterns reflect domain calibration; zero correlation to threat severity or model confidence.

### Stage 6: Hierarchical Analysis Router (HAR)
- **Input**: `BehavioralComplexityResult`.
- **Processing**: Evaluates scalar BCS against frozen research thresholds:
  - $BCS < 3.50 \implies \text{RULE\_BASED}$
  - $3.50 \le BCS < 7.50 \implies \text{LOCAL\_LLM}$
  - $BCS \ge 7.50 \implies \text{CLOUD\_LLM}$
- **Output**: `RoutingDecision` (`initial_tier`, `reason`, `thresholds_applied`).
- **Technical Purpose**: Optimize operational costs, compute resources, and latency by selectively dispatching sessions.
- **Execution**: Deterministic threshold evaluation.
- **Trust Boundary**: Scoring metric $\to$ Initial execution tier selection.
- **Version Identifier**: `har-v1`.
- **Implementation Module**: `backend/api/analysis_router.py` (`route_analysis()`).
- **Supported Tests**: `tests/test_analysis_router.py`.
- **Limitations**: Thresholds (3.50, 7.50) are empirical research defaults; HAR assigns initial tier only and does not manage execution failures.

### Stage 7: Analysis Evidence View (AEV)
- **Input**: `CanonicalForensicEvidence`.
- **Processing**: Sanitizes raw command strings and arguments, redacting sensitive secret material (private keys, API tokens, passwords) while preserving command syntax and evidentiary targets (e.g. `cat ~/.ssh/id_rsa`).
- **Output**: `AnalysisEvidenceView` (model-safe evidence payload).
- **Technical Purpose**: Prevent confidential production credentials or internal honeypot canary tokens from leaking into external model prompts.
- **Execution**: Deterministic regex pattern matching and secret shielding.
- **Trust Boundary**: Authoritative internal CFE $\to$ External/Local generative model prompt space.
- **Version Identifier**: `aev-v1.1`.
- **Implementation Module**: `backend/api/evidence_integrity.py` (`create_analysis_evidence_view()`).
- **Supported Tests**: `tests/test_evidence_integrity.py`, `tests/test_phase6a_hardening.py`.
- **Limitations**: Regex-based redaction covers known token patterns; novel high-entropy strings might require specialized tokenizers.

### Stage 8: Generative Model Execution
- **Input**: Model-safe prompt derived from AEV, structured system instructions, and schema definitions.
- **Processing**: Model infers attacker intent, semantic summary, unobserved tactics, and proposed defensive responses.
- **Output**: Raw JSON analysis envelope.
- **Technical Purpose**: Synthesize high-level contextual narrative and threat actor intent for complex sessions.
- **Execution**: Generative non-deterministic neural inference (Local: Ollama `qwen2.5:1.5b`; Cloud: Gemini Flash).
- **Trust Boundary**: Model prompt $\to$ Untrusted raw generative output.
- **Implementation Module**: `backend/api/llm_providers/ollama_provider.py`, `backend/api/llm_providers/gemini_provider.py`.
- **Supported Tests**: `tests/test_gemini_cloud_execution.py`.
- **Limitations**: Susceptible to timeouts, rate limits (HTTP 429), provider unavailability (HTTP 503), schema hallucination, and semantic drift.

### Stage 9: Forensic Output Validator (FOV)
- **Input**: Raw model analysis JSON + authoritative `CanonicalForensicEvidence`.
- **Processing**: Deterministically audits generated claims against protected forensic fields (`PROTECTED_FORENSIC_FIELDS` - 18 fields):
  - Checks authentication outcome, shell status, command count, observed command strings, and event references.
  - Rejects outputs containing protected fact contradictions (`REJECTED`).
  - Overrides minor factual drift with authoritative values (`CORRECTED`).
  - Quarantines unverified claims while preserving valid observations (`UNSUPPORTED` $\to$ evaluated for usability).
  - Confirms fully supported analyses (`VALID`).
- **Output**: `ForensicValidationResult` (status, validated analysis, contradicted claims, quarantined claims).
- **Technical Purpose**: Enforce the invariant that *generative models may interpret forensic evidence, but may never redefine it*.
- **Execution**: Deterministic validation algorithm.
- **Trust Boundary**: Untrusted generative text $\to$ Validated forensic analysis.
- **Version Identifier**: `fov-v1`.
- **Implementation Module**: `backend/api/forensic_output_validator.py` (`validate_analysis_output()`).
- **Supported Tests**: `tests/test_forensic_output_validator.py`.
- **Limitations**: Validates against observed telemetry only; cannot detect plausible hallucinations that do not contradict known facts.

### Stage 10: Cross-Tier Orchestrator (CTO)
- **Input**: `RoutingDecision`, `CanonicalAnalysisContext`, provider configurations.
- **Processing**: Orchestrates the multi-tier execution lifecycle:
  - If initial tier is `RULE_BASED`, executes deterministic rules and terminates immediately.
  - If generative tier times out, crashes, experiences secret shielding failure, or is rejected by FOV:
    - Directed acyclic escalation: `LOCAL_LLM` $\to$ `CLOUD_LLM` $\to$ `RULE_BASED`.
    - Directed acyclic de-escalation: `CLOUD_LLM` $\to$ `LOCAL_LLM` $\to$ `RULE_BASED`.
  - Caps generative attempts to at most 2 distinct tiers.
  - CTO provides bounded deterministic fallback behavior, and the evaluated hierarchical benchmark completed 72/72 sessions without an unhandled pipeline failure under tested conditions.
- **Output**: `OrchestrationResult` (`final_tier`, `status`, `validated_analysis`, `orchestration_reason`).
- **Technical Purpose**: Ensure bounded, fault-tolerant execution resilience without infinite retry loops or service halts.
- **Execution**: Deterministic state machine.
- **Trust Boundary**: Multi-tier execution management $\to$ Validated decision boundary.
- **Version Identifier**: `cto-v1`.
- **Implementation Module**: `backend/api/cross_tier_orchestrator.py` (`orchestrate_analysis()`).
- **Supported Tests**: `tests/test_cross_tier_orchestrator.py`.
- **Limitations**: Bounded to configured provider timeouts; cannot correct upstream telemetry gaps.

### Stage 11: Validated Decision State Interface
- **Input**: Completed `OrchestrationResult`.
- **Processing**: Extracts validated analytical state via `get_validated_decision_state()`. Completely strips `raw_model_analysis`, unvalidated prose, quarantined claims, and rejected assertions. Verifies evidence staleness flags.
- **Output**: `ValidatedDecisionState` object (validated intent, validated MITRE techniques, verified severity, BCS score, forensic hashes).
- **Technical Purpose**: Form a strict, tamper-evident validated decision-state boundary (airlock isolation) between generative interpretations and deception control.
- **Execution**: Deterministic data extraction and copy sanitization.
- **Trust Boundary**: Analysis layer $\to$ Control/Deception layer.
- **Implementation Module**: `backend/api/cross_tier_orchestrator.py`, `backend/api/deception_controller.py`.
- **Supported Tests**: `tests/test_cross_tier_orchestrator.py` (`test_get_validated_decision_state_*`).
- **Limitations**: Only conveys validated parameters; downstream engines receive no exploratory model thoughts.

### Stage 12: Deterministic Deception Engine (DDE)
- **Input**: `ValidatedDecisionState` + `CanonicalForensicEvidence`.
- **Processing**: Evaluates validated state against deterministic policy rules:
  - Verifies evidence and context freshness (`check_staleness()`).
  - Matches validated behavior against allowlisted capability registry (`DECEPTION_CAPABILITY_REGISTRY` - 6 capabilities):
    - `PASSIVE_TELEMETRY` (Safe passive monitoring)
    - `SESSION_SANDBOXING` (Containerized honeypot boundary)
    - `HOST_EMULATION` (Synthetic Linux host characteristics)
    - `LATENCY_THROTTLE` (Safe response throttling: 50ms - 500ms)
    - `SYNTHETIC_CREDENTIAL_DECOY` (Contained non-production credentials)
    - `DECOY_CLOUD_RESOURCE` (Synthetic cloud identity / enumeration responses)
  - Enforces action fingerprint deduplication and cooldown policies.
- **Output**: `DeceptionDecision` + `DeceptionApplicationResult` (selected capability, safe parameter template).
- **Technical Purpose**: Dynamically deploy targeted, policy-governed deception tactics while preventing arbitrary command execution.
- **Execution**: Deterministic policy engine and sandboxed capability adapters.
- **Trust Boundary**: Analytical decision state $\to$ Decoy environment manipulation.
- **Version Identifier**: `dde-v1`.
- **Implementation Module**: `backend/api/deception_controller.py` (`evaluate_deception_policy()`, `apply_deception_decision()`).
- **Supported Tests**: `tests/test_deception_controller.py`.
- **Limitations**: Capabilities operate within sandboxed mock/honeypot environments; zero live deployment to production systems.

### Stage 13: Controlled Decoy Adaptation & Feedback Cycle
- **Input**: Parameterized deception decision.
- **Processing**: Modifies decoy configuration (e.g., plants synthetic credential file, injects fake cloud metadata response). Attacker perceives altered environment and issues new commands.
- **Output**: New observational telemetry events captured by sensor.
- **Technical Purpose**: Close the adaptive cyber deception loop, creating an ongoing interactive game where each attacker response generates fresh forensic evidence.
- **Execution**: Honeypot runtime environment.
- **Trust Boundary**: Decoy modification $\to$ Attacker perception.
- **Implementation Module**: Honeypot service adapters / simulated in-memory controller.
- **Supported Tests**: `tests/test_deception_controller.py` (`test_closed_loop_*`).
- **Limitations**: Live closed-loop multi-turn interaction was verified via automated closed-loop integration tests; live real-world attacker adaptation and dwell-time extension are not empirically established.
