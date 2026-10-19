# CLOUDDECEPT RECOMMENDED PROFESSIONAL SEARCH QUERIES
**Document Identifier**: `CD-PAT-P11-13`
**Phase**: Phase 11 — Prior-Art Search, Differentiation & Novelty-Risk Analysis
**Date**: October 19, 2026
**Status**: Recommended Search Query Catalogue for Patent Counsel

---

## 1. PURPOSE & INSTRUCTIONS FOR PATENT EXAMINERS & SEARCH FIRMS

This document provides specialized, high-precision Boolean search strings and classification filters tailored for professional patent searchers, patent agents, and patent examiners. These queries are specifically formulated to interrogate USPTO Patent Public Search, EPO Espacenet, WIPO Patentscope, and Google Patents for prior art that might challenge CloudDecept's **Narrow Technical Cores (CORE-A, CORE-B, CORE-C)**.

---

## 2. PROFESSIONAL BOOLEAN QUERY FORMULATIONS

### Query Set A: Pre-Generative Deterministic Triage & Complexity Scoring (Targeting CORE-A)
*Targeting the calculation of multi-factor complexity scores over security telemetry prior to model selection.*

```text
((honeypot OR "decoy system" OR "intrusion telemetry" OR "security events")
WITH ("complexity score" OR "entropy" OR "syntactic diversity" OR "behavioral complexity")
AND ("model selection" OR "hierarchical routing" OR "triage" OR "dispatch")
AND ("rule-based" OR "heuristic" OR "deterministic")
AND ("large language model" OR "LLM" OR "generative AI" OR "neural network"))
```
- **Recommended CPC Filters**: `H04L63/1408`, `H04L63/1416`, `G06F21/55`, `G06N3/08`
- **Focus**: Finding disclosures that compute non-AI mathematical scores to bypass generative models for routine attacks.

---

### Query Set B: Dual-Digest Cryptographic Evidence Separation (Targeting CORE-B)
*Targeting systems that bind telemetry to an evidence digest and active policies to an independent configuration digest to differentiate staleness types.*

```text
((("forensic evidence" OR "honeypot telemetry" OR "audit log")
WITH ("hash" OR "digest" OR "cryptographic" OR "tamper-evident"))
AND (("context hash" OR "configuration digest" OR "policy hash")
WITH ("independent" OR "separate" OR "dual"))
AND ("evidence-stale" OR "context-stale" OR "staleness detection" OR "invalidation"))
```
- **Recommended CPC Filters**: `G06F21/64`, `H04L9/3236`, `G06F21/55`
- **Focus**: Finding dual cryptographic digests used to distinguish evidence staleness from configuration staleness in threat analysis.

---

### Query Set C: Deterministic Protected Fact Containment in Security LLMs (Targeting CORE-B)
*Targeting programmatic validation of generative model claims against protected ground-truth forensic fields with a zero-contradiction ceiling.*

```text
(("large language model" OR "generative AI" OR "LLM" OR "neural generator")
AND ("incident response" OR "forensic analysis" OR "threat intelligence")
AND ("fact verification" OR "ground truth" OR "output validation" OR "hallucination containment")
AND ("protected fields" OR "deterministic validator" OR "zero contradictions" OR "quarantine")
NOT ("secondary LLM" OR "self-reflection"))
```
- **Recommended CPC Filters**: `G06F21/55`, `G06N3/08`, `G06F40/20`
- **Focus**: Identifying non-LLM, deterministic fact containment validating security claims against immutable raw event records.

---

### Query Set D: Bounded Directed Acyclic Multi-Tier Failover (Targeting CORE-A)
*Targeting DAG-based failover between local and cloud generative models terminating in deterministic rule fallback with a hard iteration ceiling.*

```text
(("model cascade" OR "multi-tier inference" OR "model orchestration")
AND ("local model" OR "edge model")
AND ("cloud model" OR "frontier model")
AND ("directed acyclic" OR "DAG" OR "bounded fallback" OR "failover")
AND ("rule-based fallback" OR "deterministic fallback")
AND ("maximum attempts" OR "iteration ceiling"))
```
- **Recommended CPC Filters**: `G06F9/50, G06N3/08, H04L67/10`
- **Focus**: Finding bounded DAG fallback architectures that guarantee deterministic completion upon generative failure.

---

### Query Set E: Validated Decision-State Airlock & Allowlisted Deception Control (Targeting CORE-C)
*Targeting the complete isolation of generative text from honeypot controllers, mediating decoy actions via an allowlisted capability registry.*

```text
((honeypot OR "cyber deception" OR "decoy control")
AND ("allowlist" OR "capability registry" OR "pre-approved actions" OR "safety classification")
AND ("airlock" OR "isolation boundary" OR "decision state" OR "sanitized state")
AND ("prose isolation" OR "prompt injection defense")
AND ("closed-loop" OR "dynamic reconfiguration"))
```
- **Recommended CPC Filters**: `H04L63/1408`, `G06F21/55`, `G06F21/56`
- **Focus**: Finding architectures that isolate generative language models from deception actuators via an allowlisted state machine.

---

## 3. ASSIGNEE & INVENTOR PROXIMITY WATCHLIST

Patent counsel is advised to monitor ongoing filings from the following key assignees and inventors operating at the boundary of generative AI and cyber deception:

1. **Cisco Technology, Inc.**:
   - Inventors: David Arthur McGrew, Hugo Mike Latapie, Blake Anderson
   - Focus: US20240333765A1 family members, continuations, and international counterparts (EP, WO).
2. **Qualcomm Inc.**:
   - Inventors: Seyed Ali Ahmadzadeh, Gregory Gordon Rose
   - Focus: Dynamic honeypot system continuations and edge-device behavioral profiling.
3. **Acalvio Technologies, Inc.**:
   - Inventors: Ramaprabhu Panda et al.
   - Focus: Autonomous distributed deception architectures and fluid lure provisioning.
4. **Cloudflare, Inc.**:
   - Focus: Edge vs. cloud AI inference routing and latency/cost orchestration.
5. **Palo Alto Networks, Inc.**:
   - Focus: Automated attack narrative synthesis and LLM-assisted SOC automation.
6. **Stanford University (DAWN Lab / FrugalGPT Authors)**:
   - Researchers: Lingjiao Chen, Matei Zaharia, James Zou
   - Focus: Follow-up publications and patent filings on cascading LLM routers and efficiency optimizations.
