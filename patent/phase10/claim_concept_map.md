# CLOUDDECEPT TECHNICAL CLAIM CONCEPTS
*(For Independent Review by Patent Professionals — Not Final Legal Claims)*

## 1. BROAD SYSTEM CONCEPTS

### Concept 1.0: Hierarchical Security Analysis and Deception Control System
A computer-implemented cybersecurity analysis and adaptive deception system, comprising:
- a telemetry reconstruction module configured to process security event telemetry from one or more decoy sensors and generate a canonical forensic evidence envelope associated with a cryptographic evidence digest;
- a behavioral complexity evaluation engine configured to compute a scalar behavioral complexity score across a plurality of orthogonal behavioral factors of the canonical forensic evidence envelope;
- a hierarchical analysis router configured to select an initial analysis tier from a plurality of heterogeneous analysis tiers based on the behavioral complexity score, wherein the plurality of heterogeneous analysis tiers includes a deterministic rule analysis tier, a local generative analysis tier, and an external generative analysis tier;
- a forensic output validator configured to deterministically validate candidate analytical claims produced by a selected generative analysis tier against protected forensic fields of the canonical forensic evidence envelope;
- a cross-tier orchestrator configured to manage directed acyclic failover between the plurality of heterogeneous analysis tiers upon occurrence of an execution failure, secret validation failure, or validation rejection, yielding a validated decision state; and
- an adaptive deception controller configured to receive the validated decision state via a validated decision-state boundary and select an allowlisted deception action from a preconfigured capability registry to modify an operational state of the one or more decoy sensors.

---

## 2. BROAD METHOD CONCEPTS

### Concept 2.0: Method for Resource-Aware Hierarchical Cyber-Deception Analysis
A computer-implemented method for analyzing cyber threat activity and controlling adaptive deception, comprising:
1. Reconstructing an ordered sequence of attacker interactions received from a decoy environment into a canonical forensic evidence record;
2. Computing a cryptographic evidence hash over the canonical forensic evidence record to establish a tamper-evident evidence identity;
3. Calculating a normalized behavioral complexity score from the canonical forensic evidence record across a plurality of predefined forensic dimensions without executing non-deterministic generative inference;
4. Dynamically selecting an initial analysis tier from among a deterministic heuristic tier, a local neural generative tier, and a cloud-hosted neural generative tier by comparing the behavioral complexity score against one or more complexity thresholds;
5. Generating a model-safe evidence view by redacting sensitive secrets from the canonical forensic evidence record while preserving command syntax and evidentiary targets;
6. In response to selecting a generative analysis tier, executing generative analysis on the model-safe evidence view to produce candidate analytical interpretations;
7. Validating the candidate analytical interpretations deterministically against the canonical forensic evidence record to prevent modification of protected forensic fields;
8. In response to an execution timeout, secret validation failure, or forensic validation rejection of the selected generative analysis tier, orchestrating directed acyclic fallback to an alternative analysis tier;
9. Generating a validated decision state comprising verified threat attributes and confirmed tactics; and
10. Triggering a parameterized deception action selected from an allowlisted capability registry to alter the decoy environment based on the validated decision state.

---

## 3. DEPENDENT CONCEPT FAMILIES

### Family A: Deterministic Behavioral Complexity & Triage
- **Concept A.1**: The method of Concept 2.0, wherein the plurality of predefined forensic dimensions comprises command syntactic diversity, authentication velocity, observed tactical technique diversity, host reconnaissance depth, and cloud resource enumeration.
- **Concept A.2**: The method of Concept 2.0, wherein the behavioral complexity score is evaluated independently of threat severity, such that an interaction exhibiting high behavioral complexity is processable under an analytical tier distinct from an interaction exhibiting high threat severity.

### Family B: Canonical Forensic Evidence & Identity Separation
- **Concept B.1**: The method of Concept 2.0, further comprising generating an analysis context envelope binding the cryptographic evidence hash with active analysis configuration parameters, and computing a separate cryptographic analysis context hash over the analysis context envelope.
- **Concept B.2**: The method of Concept B.1, further comprising comparing a stored analysis context hash and a stored evidence hash against active session states to detect and differentiate between an evidence-stale condition and a context-stale condition.

### Family C: Model-Safe Evidence Sanitization & Secret Shielding
- **Concept C.1**: The method of Concept 2.0, wherein generating the model-safe evidence view comprises identifying sensitive secret patterns comprising private cryptographic keys, API access tokens, and authentication credentials, and replacing the identified patterns with synthetic placeholder tokens while retaining file paths and command structures.

### Family D: Deterministic Forensic Output Validation (FOV)
- **Concept D.1**: The method of Concept 2.0, wherein validating candidate analytical interpretations comprises evaluating candidate claims against a set of protected forensic fields comprising authentication success, granted shell access, executed command counts, specific command sequences, and observed event identifiers.
- **Concept D.2**: The method of Concept D.1, further comprising deterministically overriding minor factual discrepancies in the candidate analytical interpretations with authoritative values from the canonical forensic evidence record.
- **Concept D.3**: The method of Concept D.1, further comprising quarantining unverified tactical claims that lack supporting evidence in the canonical forensic evidence record, wherein quarantined claims are excluded from the validated decision state.

### Family E: Bounded Acyclic Cross-Tier Orchestration (CTO)
- **Concept E.1**: The method of Concept 2.0, wherein the directed acyclic fallback comprises transitioning execution from the local neural generative tier to the cloud-hosted neural generative tier upon occurrence of a local execution timeout.
- **Concept E.2**: The method of Concept E.1, wherein the directed acyclic fallback comprises transitioning execution from the cloud-hosted neural generative tier to the deterministic heuristic tier upon rejection of candidate interpretations by the forensic output validator or provider execution failure.
- **Concept E.3**: The method of Concept 2.0, wherein the cross-tier orchestrator restricts generative analysis attempts to at most two distinct tiers per analysis cycle and prohibits circular re-execution of previously executed tiers.

### Family F: Validated Decision-State Boundary & Allowlisted Deception Control (DDE)
- **Concept F.1**: The method of Concept 2.0, wherein unvalidated generative model text and quarantined claims are completely isolated from the adaptive deception controller by exposing solely a sanitized validated decision state structure across a validated decision-state boundary.
- **Concept F.2**: The method of Concept 2.0, wherein the allowlisted capability registry comprises passive telemetry logging, decoy session sandboxing, synthetic host emulation, controlled response latency throttling, synthetic credential injection, and decoy cloud identity emulation.
- **Concept F.3**: The method of Concept F.2, wherein each allowlisted deception capability defines an execution mode, safety classification, and required preconditions, preventing unauthorized command execution on host operating systems.

### Family G: Closed-Loop Attacker Interaction & Re-Analysis
- **Concept G.1**: The method of Concept 2.0, further comprising:
  - observing subsequent attacker commands triggered in response to the altered decoy environment;
  - reconstructing the subsequent commands into updated canonical forensic evidence;
  - computing updated cryptographic evidence hashes; and
  - initiating a fresh hierarchical analysis and deception cycle.

---

## 4. INVENTIVE COMBINATION MATRIX

| Inventive Concept Element | Implementation Module | Test Suite Reference | Empirical Benchmark Status | Invariant / Boundary |
| :--- | :--- | :--- | :--- | :--- |
| **Tamper-Evident Evidence Layer** | `evidence_integrity.py` | `test_evidence_integrity.py` | Verified across 72 sessions | Distinguishes evidence vs context hash |
| **Deterministic Complexity Triage** | `behavior_complexity.py` | `test_behavioral_complexity.py` | Evaluated across 72 sessions | Orthogonal to severity and skill |
| **Hierarchical Resource Router** | `analysis_router.py` | `test_analysis_router.py` | 77.78% cloud invocation reduction | Configurable provisional thresholds |
| **Secret Shielding (AEV)** | `evidence_integrity.py` | `test_phase6a_hardening.py` | Zero leak in cloud transmission | Regex-based token redaction |
| **Deterministic Output Validator** | `forensic_output_validator.py` | `test_forensic_output_validator.py`| 0 protected contradictions permitted| LLM cannot redefine evidence |
| **Acyclic Multi-Tier Orchestration** | `cross_tier_orchestrator.py` | `test_cross_tier_orchestrator.py` | 72/72 safe completion under test | DAG topology; max 2 generative tiers |
| **Validated Decision-State Boundary** | `cross_tier_orchestrator.py` | `test_cross_tier_orchestrator.py` | 72 clean decision states | Strips raw prose and quarantined claims |
| **Allowlisted Deception Controller** | `deception_controller.py` | `test_deception_controller.py` | 16/16 controlled policy conformance | Zero unconstrained command execution |
| **Closed Telemetry Feedback Loop** | `deception_controller.py` | `test_deception_controller.py` | Tested on multi-turn scenarios | Modifies decoy, not past telemetry |
