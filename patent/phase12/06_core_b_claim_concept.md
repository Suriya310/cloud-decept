# Technical Claim Concept: CORE-B
**Title**: Dual-Identity Forensically Constrained Generative Analysis
**Document Reference**: `patent/phase12/06_core_b_claim_concept.md`
**Phase Baseline**: Phase 12 — Professional-Review Handoff
**Date**: October 19, 2026 (Remediated Phase 12.1)
**Technical Risk Baseline**: **MEDIUM-LOW TECHNICAL COMBINATION RISK**
**Review Status**: TECHNICAL SPECIFICATION FOR PATENT COUNSEL REVIEW (NOT FINAL LEGAL CLAIMS)

---

## 1. Technical Risk & Prior-Art Context

### Risk Classification: MEDIUM-LOW TECHNICAL COMBINATION RISK
- **Why This Rating Exists**: Guardrails and post-generation filtering for LLMs are well-explored in academic and commercial literature (e.g., *NeMo Guardrails*, Rebedea et al., 2023; *Chain-of-Verification*, Dhuliawala et al., 2023; Cloudflare `US 2025/0106306 A1`). Cisco (`US 12,423,441 B2`) deploys an LLM to generate honeypot configuration commands and profiles.
- **Core Differentiation Focus**: Prior art lacks the architectural principle that **generative output is not forensic truth**. CORE-B establishes a **cryptographic dual-identity architecture** that explicitly partitions authoritative canonical forensic evidence from ephemeral analysis context:
  1. `CanonicalForensicEvidence` produces a deterministic `forensic_evidence_hash`;
  2. `CanonicalAnalysisContext` produces a separate `analysis_context_hash`.
  This allows independent, decoupled staleness detection (`EVIDENCE_STALE` vs `CONTEXT_STALE`). Furthermore, downstream consumers never ingest raw generative prose. Instead, a deterministic **Forensic Output Validator (FOV)** compares generated assertions against an allowlist of **protected forensic facts** (e.g., actual authentication status, shell access, exact commands executed). If the generative model inverts or contradicts protected facts, the system deterministically corrects, quarantines, or rejects the claims.

> [!IMPORTANT]
> **Defensive Scope Boundaries**: CORE-B does NOT claim "guaranteed truth", "zero hallucinations", or "tamper-proof evidence". SHA-256 provides digest identity and integrity comparison; it does not prove that an original observation is true or render underlying evidence immutable. CORE-B claims a technical mechanism for cryptographically bound state partitioning, model-safe projection, and deterministic protected-fact containment.

---

## 2. Technical Chain & Architecture

```
[Authoritative Honeypot Telemetry (ClickHouse)]
                     │
                     ▼
       [Canonical Evidence Synthesis (cfe-v1.1)]
       ├── Forensic Evidence Hash: SHA256(Raw Facts)
       └── Analysis Context Hash:  SHA256(Model, Prompt, Policy)
                     │
                     ├───────────────────────────────┐
                     ▼                               ▼
       [Model-Safe Evidence View (aev-v1.1)]   [Protected Forensic Facts]
       (Credentials Redacted / Masked)         (Shell, Auth, Exact Cmds)
                     │                               │
                     ▼                               │
       [Generative Analysis Engine]                  │
       (Produces Inferences & Interpretations)       │
                     │                               │
                     ▼                               ▼
       [Deterministic Forensic Output Validator (fov-v1)]
       ├── Compares Model Claims Against Protected Facts
       ├── Auto-Corrects Objective Fact Drift
       ├── Quarantines Contradicted / Ungrounded Claims
       └── Emits Whole-Analysis Rejection on Critical Contradiction
                     │
                     ▼
       [Validated Decision State]
       (Contains Only Validated Claims; Zero Raw Unconstrained Prose)
```

---

## 3. Claim Concept Layer 1: System Concept

A forensically constrained cybersecurity analysis system comprising:
1. **A Canonical Forensic Evidence Engine** configured to ingest raw telemetry from an interactive security sensor and generate a canonical forensic evidence record comprising authoritative canonical forensic evidence facts, and to compute a cryptographic forensic evidence identity uniquely derived from the canonical evidence facts;
2. **An Analysis Context Partitioning Engine** configured to maintain a canonical analysis context record comprising prompt parameters, analytical instructions, and model identifiers, and to compute a cryptographic analysis context identity derived from the context record, wherein the analysis context identity is structurally independent of the forensic evidence identity;
3. **A Dual-Identity Staleness Monitor** operatively coupled to the evidence engine and context engine, configured to independently verify:
   - an evidence-staleness condition indicating whether underlying observation facts have changed since evidence construction; and
   - a context-staleness condition indicating whether prompt parameters or analytical models have changed;
4. **An Analysis Evidence View Filter** configured to transform the canonical forensic evidence record into a model-safe evidence view by executing deterministic credential masking and secret shielding;
5. **A Generative Analysis Engine** configured to receive the model-safe evidence view and generate an interpretive analysis comprising a plurality of forensic claims; and
6. **A Deterministic Forensic Output Validator** configured to:
   - extract one or more protected authoritative forensic facts from the canonical forensic evidence record;
   - deterministically parse the interpretive analysis into discrete claim objects;
   - compare each parsed claim object against the corresponding protected authoritative forensic facts;
   - quarantine any claim object that contradicts or lacks evidentiary grounding in the protected authoritative forensic facts; and
   - output a validated decision state comprising grounded claims, wherein unconstrained generative prose is blocked from passing downstream.

---

## 4. Claim Concept Layer 2: Method Concept

A computer-implemented method for forensically constrained generative interpretation of security telemetry, comprising:
1. Generating a canonical forensic evidence data structure from authoritative honeypot session records;
2. Generating a canonical analysis context data structure representing analytical invocation metadata;
3. Calculating a first cryptographic hash over the canonical forensic evidence data structure and a second, distinct cryptographic hash over the canonical analysis context data structure;
4. Providing a sanitized representation of the canonical forensic evidence to a generative natural language model;
5. Ingesting an analytical output generated by the natural language model, the output containing candidate security assertions;
6. Comparing, by a deterministic validation processor, the candidate security assertions against protected authoritative forensic facts preserved in the canonical forensic evidence;
7. In response to detecting an assertion that contradicts a protected authoritative forensic fact, performing at least one of:
   - deterministically substituting the protected authoritative forensic fact for the contradicted assertion;
   - isolating the contradicted assertion into a quarantined claim register; and
   - rejecting the analytical output in its entirety; and
8. Emitting a structured validated decision state omitting all quarantined assertions.

---

## 5. Claim Concept Layer 3: Computer-Readable Medium Concept

A non-transitory computer-readable storage medium storing instructions that, when executed by one or more processors, cause the one or more processors to perform operations comprising:
1. Constructing a canonical forensic evidence object having a first cryptographic digest;
2. Constructing an analysis context object having a second cryptographic digest;
3. Passing a secret-shielded view of the canonical forensic evidence object to an external or local generative analysis engine;
4. Intercepting generative output from the generative analysis engine prior to downstream consumption;
5. Executing rule-based factual validation of the generative output against authoritative facts within the canonical forensic evidence object; and
6. Rejecting the generative output and signaling a cross-tier fallback condition if the generative output asserts a factual state contradicting an authoritative authentication outcome, a shell-grant outcome, or an executed command record.

---

## 6. Claim Concept Layer 4: Dependent Technical Embodiments

- **Embodiment 4.1 (Protected Fact Categories)**: The system of Layer 1, wherein the protected authoritative forensic facts comprise:
  - exact session authentication outcome (`ACCEPTED` or `REJECTED`);
  - shell granted status (`TRUE` or `FALSE`);
  - verified threat severity assessment;
  - canonical list of executed command strings;
  - authenticated or observed client network addresses; and
  - deterministic event timestamps.
- **Embodiment 4.2 (Claim Type Disaggregation)**: The method of Layer 2, wherein the parsed claim objects are categorized into:
  - `OBSERVATION` claims, which assert directly observed interaction facts and must match canonical evidence exactly; and
  - `INFERENCE` claims, which assert high-level behavioral intent or MITRE ATT&CK technique classifications and must be grounded by at least one supported observation.
- **Embodiment 4.3 (Automatic Fact Correction)**: The method of Layer 2, wherein when a candidate assertion asserts an incorrect authentication status or shell status, the deterministic validation processor automatically overwrites the assertion with the protected authoritative forensic fact and records an audit delta.
- **Embodiment 4.4 (Whole-Analysis Rejection Threshold)**: The system of Layer 1, wherein the deterministic forensic output validator marks the entire interpretive analysis as `REJECTED` when the number of contradicted protected facts exceeds a predetermined integer limit or when a critical safety invariant is violated.
- **Embodiment 4.5 (Dual Staleness Gating)**: The system of Layer 1, wherein downstream analysis or action execution is blocked when either the evidence-staleness condition or the context-staleness condition indicates state modification.
