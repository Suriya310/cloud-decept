# CLOUDDECEPT PATENT FIGURE SPECIFICATIONS
*(Detailed Reference Specifications for Formal Patent Drawings)*

## FIG. 1: OVERALL SYSTEM ARCHITECTURE & TRUST BOUNDARIES
- **Purpose**: Illustrate the complete end-to-end CloudDecept architecture, highlighting the flow of evidence across deterministic and generative trust boundaries.
- **Reference Numerals**:
  - `100`: Attacker Terminal / External Adversary.
  - `102`: Honeypot / Telemetry Sensor (e.g., Cowrie SSH daemon, API mock).
  - `104`: Telemetry Ingestion Buffer / Event Stream Queue.
  - `106`: Telemetry Collector & Session Reconstruction Engine.
  - `108`: Canonical Forensic Evidence (CFE) Module.
  - `110`: Behavioral Complexity Scoring (BCS) Engine.
  - `112`: Hierarchical Analysis Router (HAR).
  - `114`: Deterministic Rule Analysis Engine (Tier 1).
  - `116`: Model-Safe Evidence Representation Layer (AEV).
  - `118`: Local Generative Analysis Engine (Tier 2).
  - `120`: External / Cloud Generative Analysis Engine (Tier 3).
  - `122`: Forensic Output Validator (FOV).
  - `124`: Cross-Tier Orchestrator (CTO).
  - `126`: Validated Decision State Boundary (Airlock Isolation).
  - `128`: Deterministic Deception Engine (DDE).
  - `130`: Allowlisted Deception Capability Registry.
  - `132`: Controlled Decoy Environment.
  - `150`: Deterministic Trust Boundary (Authoritative Forensic Core).
  - `160`: Generative Analysis Space (Untrusted / Subordinate Zone).
  - `170`: Adaptive Deception Execution Boundary (Decoy Control).
- **Flow**: `100` interacts with `102` $\to$ events logged to `104` $\to$ reconstructed by `106` into CFE `108`. `108` feeds BCS `110`, which drives HAR `112`. HAR routes to `114` or through AEV `116` to `118`/`120`. Generative outputs from `118`/`120` are audited by FOV `122`. CTO `124` handles fallback and outputs to Validated Decision State Boundary `126`. DDE `128` selects action from Registry `130` to modify Decoy `132`, provoking further interaction from `100`.

---

## FIG. 2: TELEMETRY INGESTION & SESSION RECONSTRUCTION
- **Purpose**: Detail the reconstruction of asynchronous event streams into chronological forensic sessions.
- **Reference Numerals**:
  - `202`: Stream of Asynchronous Telemetry Events.
  - `204`: Event Deduplication & Authentication Classifier.
  - `206`: Session State Tracker & Boundary Detector.
  - `208`: Monotonic Clock Timestamp Sequencer.
  - `210`: Chronological Command Assembler.
  - `212`: Reconstructed Raw Session Record.
- **Decision Diamonds**:
  - `214`: Is session terminal (disconnect/timeout)? Yes $\to$ finalize; No $\to$ buffer events.
  - `216`: Does event contain repeated identical authentication failures? Yes $\to$ collapse with count increment.

---

## FIG. 3: CANONICAL FORENSIC EVIDENCE (CFE) GENERATION
- **Purpose**: Show how canonical forensic evidence facts are extracted, canonicalized, and hashed into distinct identities.
- **Reference Numerals**:
  - `302`: Reconstructed Session Record.
  - `304`: Canonical Session Metadata Extractor (`CanonicalSession`).
  - `306`: Deduplicated Authentication Extractor (`CanonicalAuthentication`).
  - `308`: Ordered Command Normalizer (`CanonicalCommand`).
  - `310`: Observed MITRE Technique Mapper (`CanonicalMitreObservation`).
  - `312`: Canonical JSON Serializer (deterministic key sorting, whitespace normalization).
  - `314`: SHA-256 Evidence Hasher.
  - `316`: Canonical Evidence Hash (`forensic_evidence_hash`).
  - `318`: Analysis Configuration & Policy Parameters.
  - `320`: SHA-256 Context Hasher.
  - `322`: Analysis Context Hash (`analysis_context_hash`).

---

## FIG. 4: BEHAVIORAL COMPLEXITY SCORING (BCS) COMPUTATION
- **Purpose**: Detail the deterministic calculation of the multi-factor complexity score ($0.0 - 10.0$).
- **Reference Numerals**:
  - `402`: Canonical Forensic Evidence Envelope.
  - `404`: Factor 1: Command Syntactic Diversity Evaluator (Weight: 1.5).
  - `406`: Factor 2: MITRE Technique Diversity Evaluator (Weight: 1.5).
  - `408`: Factor 3: Authentication Velocity & Complexity Evaluator (Weight: 1.0).
  - `410`: Factor 4: Sensitive File & Host Reconnaissance Evaluator (Weight: 2.0).
  - `412`: Factor 5: Cloud Identity & Resource Enumeration Evaluator (Weight: 1.5).
  - `414`: Factor 6: Behavioral Sophistication Evaluator (Weight: 1.0).
  - `416`: Factor 7: Session Length & Structural Complexity Evaluator (Weight: 1.5).
  - `418`: Weighted Factor Summer & Normalization Function.
  - `420`: Normalized Scalar Complexity Score $C \in [0.0, 10.0]$.
  - `422`: Complexity Band Classifier (LOW $\le 3.0$, MODERATE $3.0-6.0$, HIGH $6.0-8.0$, VERY HIGH $> 8.0$).

---

## FIG. 5: HIERARCHICAL ANALYSIS ROUTER (HAR) TIER SELECTION
- **Purpose**: Illustrate the deterministic dispatch of incoming sessions based on BCS thresholds.
- **Reference Numerals**:
  - `502`: Input Behavioral Complexity Score ($BCS$).
  - `504`: Decision Diamond: Is $BCS < 3.50$?
  - `506`: Tier 1 Selection: `RULE_BASED` Analysis Engine.
  - `508`: Decision Diamond: Is $3.50 \le BCS < 7.50$?
  - `510`: Tier 2 Selection: `LOCAL_LLM` Generative Engine.
  - `512`: Tier 3 Selection: `CLOUD_LLM` Generative Engine ($BCS \ge 7.50$).
  - `514`: Initial Route Metadata Generator.

---

## FIG. 6: CFE / ACX / AEV TRUST & INTEGRITY BOUNDARIES
- **Purpose**: Depict secret shielding and evidence representation before dispatching to generative models.
- **Reference Numerals**:
  - `602`: Authoritative Canonical Forensic Evidence (CFE).
  - `604`: Secret Detection & Redaction Engine (Regex & Entropy Filters).
  - `606`: Sanitized Analysis Evidence View (AEV).
  - `608`: Generative Prompt Assembly Matrix.
  - `610`: Prompt Injection / Data Leakage Barrier.
  - `612`: Generative Inference Model.

---

## FIG. 7: GENERATIVE EXECUTION & FORENSIC OUTPUT VALIDATOR (FOV)
- **Purpose**: Illustrate deterministic validation of generative claims against protected facts.
- **Reference Numerals**:
  - `702`: Candidate Generative Analysis Output (JSON).
  - `704`: Protected Fact Extractor (checks session ID, auth outcome, shell status, command count, event references).
  - `706`: Decision Diamond: Does candidate output contradict protected facts?
  - `708`: Rejection Handler: Mark as `REJECTED`, trigger CTO failover.
  - `710`: Decision Diamond: Does candidate output contain minor factual drift?
  - `712`: Correction Handler: Deterministically override with authoritative CFE values (`CORRECTED`).
  - `714`: Decision Diamond: Are tactical claims supported by evidence references?
  - `716`: Quarantine Handler: Isolate unsupported claims (`UNSUPPORTED`).
  - `718`: Validation Success Handler: Mark as `VALID`.

---

## FIG. 8: CTO BOUNDED ACYCLIC CROSS-TIER ORCHESTRATION
- **Purpose**: Diagram the directed acyclic graph (DAG) governing multi-tier failover and fallback.
- **Reference Numerals**:
  - `802`: Initial HAR Route Entry Point.
  - `804`: Branch: If `RULE_BASED` $\to$ Execute rules $\to$ Terminal Output.
  - `806`: Branch: If `LOCAL_LLM` $\to$ Attempt Tier 1.
  - `808`: Decision: Local timeout or FOV rejection?
    - If Success $\to$ Accept Output.
    - If Failure $\to$ Escalate to `CLOUD_LLM` (Attempt Tier 2).
  - `810`: Decision: Cloud timeout, HTTP 503, or FOV rejection?
    - If Success $\to$ Accept Output.
    - If Failure $\to$ De-escalate to Terminal `RULE_BASED` fallback.
  - `812`: Branch: If `CLOUD_LLM` $\to$ Attempt Tier 1.
  - `814`: Decision: Cloud failure or FOV rejection?
    - If Failure $\to$ Attempt `LOCAL_LLM` (Attempt Tier 2).
    - If Local Failure $\to$ De-escalate to Terminal `RULE_BASED` fallback.
  - `816`: Safety Invariant: Maximum 2 generative attempts; zero circular loops.

---

## FIG. 9: VALIDATED DECISION STATE BOUNDARY
- **Purpose**: Show the structural separation between analysis results and deception control inputs.
- **Reference Numerals**:
  - `902`: Raw Analysis Record (contains raw generative prose, quarantined claims, provider debug logs).
  - `904`: Boundary Extraction Function (`get_validated_decision_state()`).
  - `906`: Sanitized Validated Decision State (validated intent, confirmed MITRE techniques, verified severity, hashes).
  - `908`: Downstream Adaptive Deception Controller.

---

## FIG. 10: DDE CAPABILITY REGISTRY & ACTION SELECTION
- **Purpose**: Detail the deterministic policy evaluation and allowlisted capability dispatch.
- **Reference Numerals**:
  - `1002`: Validated Decision State.
  - `1004`: Staleness & Freshness Auditor (`check_staleness()`).
  - `1006`: Policy Rule Evaluator (matches BCS, intent, and MITRE techniques).
  - `1008`: Allowlisted Capability Registry (`DECEPTION_CAPABILITY_REGISTRY`):
    - `1008a`: `PASSIVE_TELEMETRY`
    - `1008b`: `SESSION_SANDBOXING`
    - `1008c`: `HOST_EMULATION`
    - `1008d`: `LATENCY_THROTTLE`
    - `1008e`: `SYNTHETIC_CREDENTIAL_DECOY`
    - `1008f`: `DECOY_CLOUD_RESOURCE`
  - `1010`: Action Parameterizer & Precondition Validator.
  - `1012`: Cooldown & Deduplication Verifier.
  - `1014`: Sandboxed Capability Adapter Execution.

---

## FIG. 11: CLOSED-LOOP ADAPTIVE DECEPTION FEEDBACK CYCLE
- **Purpose**: Illustrate the multi-cycle adaptive game loop between adversary and deception controller.
- **Reference Numerals**:
  - `1102`: Cycle $N$ Attacker Interaction.
  - `1104`: Cycle $N$ Canonical Forensic Evidence & Hash Generation.
  - `1106`: Cycle $N$ Triage, Analysis & Validation.
  - `1108`: Cycle $N$ Deception Decision & Decoy Modification.
  - `1110`: Adversary Observes Altered Decoy State.
  - `1112`: Cycle $N+1$ Attacker Interaction (Triggered by Decoy Modification).
  - `1114`: Cycle $N+1$ Fresh Telemetry & Updated Evidence Hash.

---

## FIG. 12: EXPERIMENTAL BENCHMARK HARNESS TOPOLOGY
- **Purpose**: Depict the controlled 4-arm comparative evaluation harness across `cd-eval-v1.1`.
- **Reference Numerals**:
  - `1202`: Evaluation Dataset (`cd-eval-v1.1`, 72 sessions).
  - `1204`: Arm 1: `RULE_ONLY` Pipeline Runner (Forced baseline).
  - `1206`: Arm 2: `LOCAL_ONLY` Pipeline Runner (Forced baseline, Ollama `qwen2.5:1.5b`).
  - `1208`: Arm 3: `CLOUD_ONLY` Pipeline Runner (Forced baseline, Gemini Flash).
  - `1210`: Arm 4: `HIERARCHICAL` Pipeline Runner (CloudDecept HAR + CTO).
  - `1212`: Independent Metric Scorer & Audit Engine (`phase9b-metric-spec-v1.1`).
  - `1214`: Raw JSONL Result Repositories & Cryptographic Manifest.

---

## FIG. 13: MEASURED CLOUD-TIER INVOCATION COMPARISON
- **Purpose**: Bar chart showing measured cloud invocations across evaluation arms.
- **Data Points**:
  - `CLOUD_ONLY`: 72 Cloud Invocations (100% cloud reliance).
  - `HIERARCHICAL`: 16 Cloud Invocations (77.78% reduction).
  - Breakdown of Hierarchical: 56 sessions resolved directly via deterministic rules (3.83 ms max latency); 16 sessions invoked cloud (15 local timeouts escalated + 1 initial cloud); 9 accepted, 7 rejected by FOV and safely fallen back to rules.
