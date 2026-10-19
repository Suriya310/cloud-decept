# CLOUDDECEPT PRIOR-ART & NOVELTY RISK REGISTER
**Document Identifier**: `CD-PAT-P11-12`
**Phase**: Phase 11 — Prior-Art Search, Differentiation & Novelty-Risk Analysis
**Date**: October 19, 2026
**Status**: Authoritative Risk Assessment

---

## 1. PURPOSE & METHODOLOGY

This risk register catalogues the specific technical, legal, and prior-art hurdles identified during the Phase 11 adversarial investigation. Each risk is scored for Severity (High, Medium, Low) and Probability of Assertion by an Examiner (High, Medium, Low), followed by actionable mitigation recommendations for patent counsel.

---

## 2. PRIOR-ART NOVELTY & OBVIOUSNESS RISKS

| Risk ID | Title / Vulnerability Area | Severity | Probability | Impacted Concept | Technical Description & Prior Art Basis | Recommended Drafting & Prosecution Mitigation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **R01** | Broad Generative Honeypot Anticipation | **HIGH** | **HIGH** | Broad Concept 1.0, 2.0 | Cisco US20240333765A1 claims using generative LLMs for deception, honeypots, and feedback. Broad claims like "a honeypot using an LLM" will be anticipated under 35 U.S.C. § 102. | Disclaim generic LLM-based honeypots. Anchor independent claims to the specific three-tier architecture, pre-generative BCS triage, and deterministic output validation. |
| **R02** | Obviousness of Model Cascading | **HIGH** | **HIGH** | HAR v1, CTO v1 | FrugalGPT (Chen 2023) and RouteLLM (Ong 2024) disclose cascading queries across small and large LLMs to optimize cost and latency. Examiners will cite this under § 103 against multi-model routing. | Emphasize *pre-generative* triage based on multi-factor behavioral complexity orthogonal to threat severity, and the terminal fallback to deterministic rules. |
| **R03** | Obviousness of Output Guardrails | **HIGH** | **HIGH** | FOV v1 | NeMo Guardrails (NVIDIA 2023) discloses output fact-checking and topical containment. Examiners may argue output validation is conventional. | Distinguish FOV's deterministic, programmatic 18-field ground-truth verification from NeMo's probabilistic secondary-LLM verification. Emphasize sub-millisecond execution and 0-contradiction ceiling. |
| **R04** | Subject-Matter Eligibility (Alice / § 101) | **MEDIUM** | **HIGH** | Method Claims | Reconstructing data, calculating a score, and routing queries could be characterized by an examiner as abstract "data classification and mathematical manipulation". | Frame claims around concrete technical improvements in computer network security, telemetry memory structures, cryptographic digests, and physical/virtual decoy device state alteration. |
| **R05** | Obviousness of Secret Redaction | **MEDIUM** | **MEDIUM** | AEV v1.1 | PII redaction and regex token masking are widely known in data loss prevention (DLP) and log management. | Claim the dual-benefit structure of `aev-v1.1`: neutralizing credential payloads while strictly preserving command syntax and target structures for LLM analysis. |
| **R06** | Decoy State Mutation Combinations | **MEDIUM** | **MEDIUM** | DDE v1 | Qualcomm US20170134405A1 and Acalvio US10951642B2 disclose dynamic honeypots and decoy actuation based on behavioral triggers. | Restrict claims to the combination of the validated decision-state airlock boundary, the allowlisted capability registry, and non-mutating evidence retention. |
| **R07** | Dual-Digest Obviousness Argument | **LOW** | **MEDIUM** | CFE v1.1, ACX v1.1 | Examiners might argue computing hashes over configuration and data is standard software engineering practice. | Emphasize the functional interdependence: enabling independent detection and handling of evidence-stale vs context-stale states in automated AI deception systems. |
| **R08** | Empirical Limitation Disclosure | **LOW** | **LOW** | Phase 10 / Benchmark | Phase 9B benchmark evaluated 72 sessions of `cd-eval-v1.1` under specific Ollama and Gemini models; overclaiming universal performance could lead to enablement or written description challenges under 35 U.S.C. § 112. | Accurately disclose benchmark scope and parameter baselines; avoid asserting that the system eliminates 100% of all possible zero-day threats in unconstrained environments. |

---

## 3. SUMMARY RISK HEATMAP

```
                    PROBABILITY
                 Low       Medium      High
             +----------+----------+----------+
        High |          |          | R01, R02 |
             |          |          | R03      |
SEVERITY     +----------+----------+----------+
      Medium |          | R05, R06 | R04      |
             +----------+----------+----------+
         Low | R08      | R07      |          |
             +----------+----------+----------+
```

---

## 4. ACTIONABLE MITIGATION ROADMAP FOR PATENT COUNSEL

1. **Abandon Generic Broad Claims**: Do not file independent claims directed merely to "a system for analyzing cyber attacks using a language model" or "an adaptive honeypot using an LLM".
2. **Standardize on the Three Narrow Cores**: Draft three independent claim sets mapped strictly to **CORE-A** (Orchestration & Triage), **CORE-B** (Integrity & Protected Fact Containment), and **CORE-C** (Airlock & Allowlisted Deception).
3. **Incorporate Benchmark Invariants as Dependent Claims**: Draft dependent claims citing the specific 18 protected forensic fields, the hard cap of at most two generative attempts, and the non-mutating evidence integrity constraint.
4. **Prepare Section 101 Technical Narrative**: Emphasize how CloudDecept solves specific computing challenges: avoiding cloud API exhaustion, eliminating non-deterministic LLM hallucinations in security logging, and preventing untrusted command injection into honeypot daemons.
