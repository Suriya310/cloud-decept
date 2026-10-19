# CLOUDDECEPT NARROW TECHNICAL CORE CONCEPTS (CORE-A, CORE-B, CORE-C)
**Document Identifier**: `CD-PAT-P11-11`
**Phase**: Phase 11 — Prior-Art Search, Differentiation & Novelty-Risk Analysis
**Date**: October 19, 2026
**Status**: Core Patentable Combinations Specification

---

## 1. STRATEGIC PURPOSE OF NARROW TECHNICAL CORES

In view of the prior art identified in Phase 11 (particularly Cisco's US20240333765A1 on LLM honeypots and FrugalGPT on generic model cascading), broad claims directed broadly to "an LLM-powered honeypot" or "routing security alerts to different LLMs" face acute novelty and obviousness rejections.

To provide patent counsel with the strongest, most defensible claiming positions, this document consolidates the invention into three (3) distinct, highly integrated **Narrow Technical Cores**:
- **CORE-A**: Pre-Generative Deterministic Forensic Triage & Bounded Acyclic Failover Orchestration
- **CORE-B**: Dual-Digest Evidence Integrity & Deterministic Protected Fact Containment
- **CORE-C**: Validated-State Air-Gapped Closed-Loop Adaptive Deception Architecture

---

## 2. CORE-A: PRE-GENERATIVE FORENSIC TRIAGE & BOUNDED ACYCLIC ORCHESTRATION

### Inventive Combination
A computer-implemented method and system integrating:
1. Reconstructing decoy interaction telemetry into a structured forensic session record;
2. Evaluating a scalar behavioral complexity score (`bcs-v1.1`) directly from telemetry across orthogonal behavioral dimensions (command syntax entropy, authentication probe velocity, reconnaissance depth, cloud API exploration) prior to invoking any neural network;
3. Dynamically routing the record across heterogeneous analysis tiers (`har-v1`), dispatching low-complexity sessions ($BCS < 3.50$) to an instant deterministic rule engine and higher-complexity sessions to neural generative tiers;
4. Enforcing a bounded, directed acyclic graph (DAG) orchestration state machine (`cto-v1`) that limits generative inference attempts to at most two (2) distinct tiers per analysis cycle; and
5. Terminating all unresolvable generative execution paths (timeouts, rate limits, secret shielding alerts, or validation rejections) in deterministic rule fallback, guaranteeing 100% pipeline completion without unhandled failure.

### Prior Art Distinctions
- **Over Cisco US20240333765A1**: Cisco sends all honeypot queries to generative LLMs; CORE-A executes pre-generative triage that resolves 77.78% of events deterministically with zero model overhead.
- **Over FrugalGPT / RouteLLM**: Prior cascades query small models first and cascade upward based on output quality; CORE-A evaluates mathematical complexity *before* any model invocation and guarantees deterministic rule fallback.

---

## 3. CORE-B: DUAL-DIGEST EVIDENCE INTEGRITY & PROTECTED FACT CONTAINMENT

### Inventive Combination
A computer-implemented method and system integrating:
1. Generating a canonical forensic evidence envelope (`cfe-v1.1`) from observed decoy sensor telemetry and binding it to a first cryptographic SHA-256 evidence digest;
2. Generating an analysis context envelope (`acx-v1.1`) binding active analysis thresholds, model parameters, and deception policies to a second independent cryptographic SHA-256 context digest;
3. Detecting and independently distinguishing between an **evidence-stale** condition and a **context-stale** condition by tracking changes across the dual independent digests;
4. Generating a model-safe evidence view (`aev-v1.1`) by redacting sensitive secrets while preserving command syntax structures;
5. Executing generative neural analysis over the model-safe view to generate candidate analytical assertions; and
6. Passing candidate assertions through a deterministic forensic output validator (`fov-v1`) that audits eighteen (18) protected forensic fields, enforcing an invariant of zero permitted contradictions against observed telemetry, deterministically overriding minor factual discrepancies, and quarantining unsupported claims.

### Prior Art Distinctions
- **Over Cisco US20240333765A1**: Cisco permits generative models to synthesize unconstrained statements; CORE-B strictly subordinates model outputs to deterministic evidence fields with zero allowed contradictions.
- **Over NeMo Guardrails**: NeMo uses secondary LLMs for conversational fact checking; CORE-B utilizes deterministic, programmatic field comparison against cryptographic ground truth with sub-millisecond execution.
- **Over Standard SIEMs**: Standard systems rely on single timestamps; CORE-B's dual independent digests cleanly decouple telemetry updates from policy updates.

---

## 4. CORE-C: VALIDATED-STATE AIR-GAPPED CLOSED-LOOP DECEPTION ARCHITECTURE

### Inventive Combination
A computer-implemented method and system integrating:
1. Reconstructing honeypot interaction telemetry and generating candidate analytical claims via a multi-tier analysis architecture;
2. Deterministically verifying candidate claims against protected ground-truth forensic fields to yield a sanitized, validated decision state;
3. Interposing an impermeable validated decision-state boundary that completely strips generative natural-language prose, conversational explanations, and quarantined claims;
4. Feeding solely the validated decision state (comprising confirmed MITRE technique IDs, canonical severity levels, and verified attacker attributes) to an adaptive deception controller (`dde-v1`);
5. Selecting a parameterized deception action exclusively from a preconfigured allowlisted capability registry enforcing safety classifications and execution preconditions; and
6. Altering the controlled decoy environment (e.g., exposing synthetic credentials, throttling shell latency, emulating fake cloud identities) to elicit subsequent adversary interactions while maintaining historical forensic telemetry in an immutable, tamper-evident state.

### Prior Art Distinctions
- **Over Cisco US20240333765A1 & Spitale et al.**: Prior generative honeypots feed raw LLM text directly to the decoy interface, creating prompt injection vulnerabilities; CORE-C interposes an air-gap boundary and an allowlisted capability registry.
- **Over Qualcomm US20170134405A1**: Qualcomm uses simple heuristic triggers on mobile devices; CORE-C couples multi-tier AI verification with an allowlisted capability registry and non-mutating evidence retention.
- **Over Commercial Deception Fabrics (Acalvio, Attivo)**: Commercial fabrics lack generative multi-tier inference and fact containment, relying purely on static rules or offline configurations.

---

## 5. MAPPING OF TECHNICAL CORES TO PROPOSED INDEPENDENT CLAIMS

| Core Identifier | Primary Architectural Focus | Proposed Independent Claim Type | Key Technical Invariant |
| :--- | :--- | :--- | :--- |
| **CORE-A** | Pre-Generative Triage & Bounded Failover | Method & System (Orchestration) | Pre-model BCS scoring + DAG $\le 2$ gen attempts + 100% rule fallback |
| **CORE-B** | Dual-Digest Integrity & Fact Containment | System & Apparatus (Forensic Integrity)| Dual SHA-256 digests + 18 protected fields + 0-contradiction ceiling |
| **CORE-C** | Air-Gapped Deception & Closed Loop | System & Method (Adaptive Deception) | Decision-state airlock + allowlisted registry + non-mutating feedback |
