# CLOUDDECEPT COMBINATION RISK & OBVIOUSNESS REVALIDATION (PHASE 11.1)
**Document Identifier**: `CD-PAT-P11.1-08`
**Phase**: Phase 11.1 — Prior-Art Source Integrity Rebuild & Differentiation Revalidation
**Date**: October 19, 2026
**Status**: Technical Combination Risk Revalidation
**Disclaimer**: REQUIRES PATENT PROFESSIONAL REVIEW — Technical analysis only; contains no legal conclusions regarding patentability, novelty, obviousness, or freedom to operate.

---

## 1. OBJECTIVE AND ADVERSARIAL FRAMEWORK

Following the purging of mismatched citations from the analytical corpus in Phase 11.1, this document reconstructs the technical combination risks facing CloudDecept. The objective is to evaluate whether a person having ordinary skill in the art (PHOSITA) could combine the **verified prior-art references** to achieve the technical functionality of CloudDecept's three core candidate combinations:
- **CORE-A Candidate**: Pre-Generative Complexity Triage & Bounded Acyclic Orchestration
- **CORE-B Candidate**: Canonical Evidence Integrity, Dual Digests & Protected-Fact Validation
- **CORE-C Candidate**: Validated-State Boundary, Allowlisted Deception & Non-Mutating Closed Loop

---

## 2. VERIFIED PRIMARY REFERENCE CORPUS & CHRONOLOGICAL CLASSIFICATION

All references evaluated below have been independently verified against official registries. Dates are categorized objectively without making legal determinations of prior-art qualification:

| Reference Identifier | Short Citation | Official Date Milestone | Chronological Technical Classification | Primary Disclosed Technical Feature |
| :--- | :--- | :--- | :--- | :--- |
| **PAT-001** | Cisco US20240333765A1 | Priority: 2023-03-31; Pub: 2024-10-03 | DATE RELATION REQUIRES INVENTOR/FILING INFORMATION | Generative LLMs for cyber deception, honeypots, and interaction telemetry feedback. |
| **PAT-002** | Qualcomm US20170134405A1 | Priority & Filing: 2015-11-09 | EARLIER TECHNICAL REFERENCE | Evaluating device behavior to trigger dynamic honeypot states and decoy alterations. |
| **PAT-003** | Cloudflare US20250106306A1 | Priority: 2023-09-26; Pub: 2025-03-27 | DATE RELATION REQUIRES INVENTOR/FILING INFORMATION | Distributing AI inference requests across heterogeneous edge and cloud compute servers. |
| **PAT-005-CORR** | Acalvio US9756075B1 | Filing: 2016-11-22; Grant: 2017-09-05 | EARLIER TECHNICAL REFERENCE | Projecting network deception mechanisms and dynamically concealing them from scans. |
| **PAT-006-CORR** | Illusive US10333977B1 | Filing: 2018-08-23; Grant: 2019-06-25 | EARLIER TECHNICAL REFERENCE | Deploying endpoint hooks on credential stores to deliver synthetic deceptive credentials. |
| **NPL-001** | FrugalGPT (Chen et al. 2023) | Published: 2023-05-09 | DATE RELATION REQUIRES INVENTOR/FILING INFORMATION | Cascading inference across cheap/small and expensive/large LLMs based on quality scoring. |
| **NPL-002** | RouteLLM (Ong et al. 2024) | Published: 2024-06-27 | DATE RELATION REQUIRES INVENTOR/FILING INFORMATION | Preference-driven router models selecting between strong and weak LLMs. |
| **NPL-003** | NeMo Guardrails (NVIDIA 2023) | Published: 2023-10-16 | DATE RELATION REQUIRES INVENTOR/FILING INFORMATION | Programmable runtime rails (Colang) intercepting prompts and outputs for fact verification. |
| **NPL-004-CORR1** | Sladić et al. (EuroS&PW 2024) | Published: 2024-07-08 | DATE RELATION REQUIRES INVENTOR/FILING INFORMATION | Interactive shell emulation for SSH honeypots using Large Language Models. |
| **NPL-008** | Neil Rowe (2004) | Published: 2004-10-10 | EARLIER TECHNICAL REFERENCE | Cognitive honeypots, deception realism metrics, and counter-counterdeception tactics. |

---

## 3. ADVERSARIAL COMBINATION ANALYSIS AGAINST CORE-A

### Candidate Combination: CORE-A
1. Pre-generative deterministic complexity evaluation (`bcs-v1.1`) calculated across orthogonal telemetry factors before querying any model;
2. Heterogeneous tier routing (`har-v1`), dispatching low-complexity attacks directly to deterministic rules and higher-complexity attacks to neural models;
3. Directed acyclic graph failover (`cto-v1`) restricting generative analysis attempts to at most two (2) tiers per cycle; and
4. Terminal fallback to deterministic rule analysis upon any failure.

### The Adversarial Combination Argument
An examiner could assemble:
- **Cisco PAT-001** (teaching generative LLMs in honeypots);
- **FrugalGPT NPL-001** or **RouteLLM NPL-002** (teaching multi-model routing across small/local and large/cloud models);
- **Cloudflare PAT-003** (teaching heterogeneous distributed AI inference routing); and
- **Qualcomm PAT-002** or **Acalvio PAT-005-CORR** (teaching deterministic rule-based security systems).

**Hypothetical Examiner Rejection Argument**:
> *"It would have been obvious to a PHOSITA to combine Cisco's generative honeypot with the multi-tier model routing of FrugalGPT and Cloudflare to reduce cloud inference costs, and to provide a standard rule-based backup for routine attacks, as taught by Qualcomm or Acalvio."*

### Technical Vulnerabilities of the Combination Argument
1. **Pre-Generative Triage vs. Post-Hoc Model Cascades**:
   - In FrugalGPT, the cascade mechanism executes *after* querying an initial generative model. FrugalGPT generates text using model $M_1$, scores the output quality, and escalates to $M_2$ if the quality score is below a threshold.
   - CloudDecept computes an objective, multi-factor mathematical complexity score (`bcs-v1.1`) directly from telemetry *prior to invoking any model*. For routine events ($BCS < 3.50$, representing 77.78% of the evaluated benchmark), neural inference is bypassed entirely, resolving in $\le 3.83$ ms with zero model overhead.
   - Combining Cisco with FrugalGPT yields a system that calls an LLM for every event; it does not teach or suggest evaluating mathematical complexity over forensic telemetry to bypass neural models completely.
2. **Deterministic Terminal Rule Fallback Invariant**:
   - In FrugalGPT, the cascade terminates on the most expensive generative model ($M_K$); if $M_K$ fails or times out, the system errors out.
   - CloudDecept enforces a bounded acyclic graph (`cto-v1`) that terminates unresolvable generative paths in a **deterministic rule engine**. Under evaluated benchmark testing, this completed 72/72 sessions without an unhandled pipeline failure.
   - Neither FrugalGPT, Cisco, nor Cloudflare teaches or suggests terminating an AI model cascade into a deterministic heuristic analysis engine.

---

## 4. ADVERSARIAL COMBINATION ANALYSIS AGAINST CORE-B

### Candidate Combination: CORE-B
1. Canonical forensic evidence envelope (`cfe-v1.1`) bound to a first cryptographic SHA-256 evidence digest;
2. Analysis context envelope (`acx-v1.1`) bound to a second independent cryptographic SHA-256 context digest;
3. Independent detection and differentiation of evidence-stale versus context-stale conditions;
4. Model-safe evidence view (`aev-v1.1`) with regex secret redaction preserving command syntax; and
5. Deterministic forensic output validation (`fov-v1`) against 18 protected forensic fields, preventing detected protected-fact contradictions from entering validated analytical output.

### The Adversarial Combination Argument
An examiner could assemble:
- **Cisco PAT-001** (teaching LLMs for cyber deception);
- **NeMo Guardrails NPL-003** (teaching input/output guardrails and fact verification);
- **Standard Hashing Standards** (teaching SHA-256 hashing of digital records); and
- **Standard DLP / Sanitization** (teaching regex masking of sensitive data).

**Hypothetical Examiner Rejection Argument**:
> *"It would have been obvious to a PHOSITA to add standard input sanitization and output guardrails (as in NeMo Guardrails) to Cisco's LLM honeypot, and to hash the evidence and configuration to verify integrity, because hashing and input/output filtering are standard software engineering practices."*

### Technical Vulnerabilities of the Combination Argument
1. **The Dual-Digest Decoupling Invariant (`cfe-v1.1` vs. `acx-v1.1`)**:
   - While computing hashes over data or configuration is individually known, none of the reviewed references disclose or suggest maintaining **dual independent cryptographic digests** to differentiate between an evidence-stale state (attacker interaction changed $\to$ triggers re-triage) and a context-stale state (system configuration or deception policy changed $\to$ re-evaluates deception capability without invalidating raw evidence).
2. **Deterministic Fact Containment vs. Probabilistic LLM Rails**:
   - NeMo Guardrails evaluates factual grounding using conversational dialogue rails, vector embedding similarity, or secondary LLM queries.
   - CloudDecept's FOV v1 executes deterministic, programmatic audits directly against 18 protected forensic fields extracted from the canonical evidence record. It subordinates the model to ground-truth telemetry: overriding minor discrepancies, quarantining unverified tactical claims, and preventing protected-fact contradictions from entering validated output under the tested corpus.

---

## 5. ADVERSARIAL COMBINATION ANALYSIS AGAINST CORE-C

### Candidate Combination: CORE-C
1. Transforming candidate generative interpretations into a validated decision state;
2. Interposing a validated decision-state boundary completely isolating raw model prose and quarantined claims;
3. Feeding solely validated decision states to an adaptive deception controller (`dde-v1`);
4. Mediating decoy reconfiguration through an allowlisted capability registry with safety classifications; and
5. Altering the controlled decoy environment without mutating historical forensic logs.

### The Adversarial Combination Argument
An examiner could assemble:
- **Cisco PAT-001** or **Sladić NPL-004-CORR1** (teaching generative LLM honeypots);
- **Qualcomm PAT-002** (teaching dynamic honeypot reconfiguration based on behavioral triggers); and
- **Acalvio PAT-005-CORR** or **Illusive PAT-006-CORR** (teaching allowlisted decoy deployment and credential injection).

**Hypothetical Examiner Rejection Argument**:
> *"It would have been obvious to a PHOSITA to combine Cisco's LLM honeypot with the dynamic decoy actuation of Qualcomm or the credential injection of Illusive Networks, using a boundary to pass detected threats to the actuator."*

### Technical Vulnerabilities of the Combination Argument
1. **The Validated Decision-State Airlock**:
   - In Cisco (PAT-001) and Sladić et al. (NPL-004-CORR1), the generative model directly outputs deceptive network traffic or shell responses to the interacting user.
   - CloudDecept does not permit generative text to reach system actuators. The validated decision-state boundary completely strips generative prose, conversational text, and quarantined assertions, transmitting solely structured, verified tactical indicators (verified MITRE technique IDs, canonical severity levels, confirmed attacker attributes).
2. **Allowlisted Capabilities Driven Exclusively by Validated States**:
   - Illusive (PAT-006-CORR) and Acalvio (PAT-005-CORR) actuate decoys through static endpoint hooks or network scan filters without generative AI validation.
   - CloudDecept drives a safety-classified capability registry (`dde-v1`) whose preconditions are evaluated exclusively against validated decision states, ensuring that unverified LLM hallucinations cannot trigger unauthorized host modifications.
3. **Non-Mutating Evidence Constraint**:
   - While altering the external decoy environment, CloudDecept maintains historical canonical evidence envelopes and digests in an append-only, immutable state.

---

## 6. COMBINATION RISK SUMMARY & PROFESSIONAL REVIEW DIRECTIVE

| Candidate Combination | Primary Threat References | Technical Distinction Remaining | Obviousness Risk Assessment | Professional Review Recommendation |
| :--- | :--- | :--- | :--- | :--- |
| **CORE-A** | Cisco + FrugalGPT + Cloudflare | Pre-generative mathematical triage (`bcs-v1.1`) bypassing models for 77.78% of events + terminal rule fallback DAG. | **MEDIUM** | Focus claims on pre-model complexity scoring orthogonal to severity, and bounded failover terminating in rules. |
| **CORE-B** | Cisco + NeMo Guardrails + Hashing | Dual independent cryptographic digests distinguishing evidence vs context staleness + deterministic 18-field ground-truth audit. | **MEDIUM-LOW** | Focus claims on the functional interdependence of the dual digests and programmatic fact containment. |
| **CORE-C** | Cisco + Qualcomm + Illusive + Sladić | Validated decision-state boundary isolating prose from actuator + allowlist registry driven strictly by verified states + immutable logs. | **MEDIUM** | Focus claims on the structural airlock boundary stripping prose and gating the allowlisted capability registry. |

> **IMPORTANT**: This analysis evaluates technical combination mechanics only. A formal assessment of obviousness under 35 U.S.C. § 103 or Article 56 EPC requires professional patent attorney review.
