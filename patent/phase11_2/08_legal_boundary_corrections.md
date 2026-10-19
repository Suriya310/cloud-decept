# Legal Boundary Hardening, Terminology Corrections & Critical-Date Blocker
**Document Reference**: `patent/phase11_2/08_legal_boundary_corrections.md`
**Phase Baseline**: Phase 11.2 Hardened Specification
**Audit Cutoff Date**: October 19, 2026
**Status**: COMPLETE — GOVERNANCE & LEXICAL BOUNDARY SPECIFICATION

---

## 1. Purpose & Legal Non-Advisory Notice

This document establishes the precise lexical, architectural, and governance boundaries governing all CloudDecept patent-preparation documentation.

**Core Mandate**: Antigravity and technical contributors are not licensed patent attorneys or registered patent agents. This work represents technical prior-art research, engineering disclosure structuring, and forensic audit analysis. It **does not constitute legal advice, a patentability opinion, an infringement analysis, a freedom-to-operate study, or a formal legal determination under United States or international patent law**.

All evaluations, matrices, and reports must adhere strictly to the rules and phrasing specified herein.

---

## 2. Elimination of Legal Conclusion Terminology

### 2.1. Prohibited Legal Formulations & Mandatory Replacements

The following legal phrases are **prohibited** from all technical research artifacts:

| Prohibited Formulations | Why Prohibited | Mandatory Technical Replacement |
| :--- | :--- | :--- |
| *"will be anticipated under 35 U.S.C. §102"* / *"anticipates the invention"* | Anticipation is a legal conclusion requiring identity of all claimed elements under statutory standards applied by an examiner or court. | *"Within the verified references reviewed through October 19, 2026, no single reference was located that explicitly disclosed the following complete combination..."* OR *"This reference presents very high technical overlap with broad concepts directed merely to [X]. Legal treatment requires patent-professional review and an authoritative CloudDecept critical date."* |
| *"obviousness combination under 35 U.S.C. §103"* / *"no obvious combination was located"* | Obviousness requires legal assessment of prior art scope, differences, level of ordinary skill, motivation to combine, and secondary considerations. | *"No reviewed technical combination was identified as explicitly providing all listed elements."* Use: `MULTI-REFERENCE TECHNICAL COMBINATION RISK` with ratings: `HIGH`, `MEDIUM`, `LOW`, `UNCLEAR`. |
| *"invalidating prior art"* | Prior art cannot be declared legally invalidating without patent examination or judicial adjudication. | *"Reference exhibiting substantial technical overlap with broad candidate concepts."* |
| *"novel"* / *"patentable"* / *"non-obvious"* | Connotes a legal determination of patentability under 35 U.S.C. §§101, 102, 103. | *"Narrow technical core candidate"* / *"Technically differentiated combination under reviewed prior art."* |

### 2.2. Standardized Reference Characterization for Cisco (`PAT-001`)
When referencing Cisco `PAT-001` (`US20240333765A1`), the following exact phrasing is required:
> *"This reference presents very high technical overlap with broad concepts directed merely to LLM-generated cybersecurity deception or LLM-powered honeypots. Legal treatment requires patent-professional review and an authoritative CloudDecept critical date."*

---

## 3. Architectural Terminology Hardening

Colloquial and overclaimed architectural statements have been purged and replaced with exact, implementation-verified terms:

```
+----------------------------------------------------------------------------------------------------+
| ARCHITECTURAL TERMINOLOGY NORMALIZATION TABLE                                                      |
+------------------------------------+---------------------------------------------------------------+
| Banned / Disallowed Phrasing       | Mandatory Implementation-Accurate Phrasing                   |
+------------------------------------+---------------------------------------------------------------+
| "air-gapped"                       | validated decision-state boundary                             |
| "physical isolation"               | validated decision-state boundary                             |
| "completely isolates"              | interposes a validated decision-state boundary between        |
|                                    | unverified model output and operational execution             |
+------------------------------------+---------------------------------------------------------------+
| "ground-truth supremacy"           | authoritative canonical forensic evidence                     |
+------------------------------------+---------------------------------------------------------------+
| "historical evidence immutability" | tamper-evident canonical evidence identity;                   |
|                                    | DDE does not modify historical telemetry                      |
+------------------------------------+---------------------------------------------------------------+
| "guaranteed completion"            | bounded acyclic cross-tier fallback; the evaluated            |
|                                    | hierarchical benchmark completed 72/72 sessions without an    |
|                                    | unhandled pipeline failure under tested conditions            |
+------------------------------------+---------------------------------------------------------------+
| "0-contradiction ceiling"          | Under the evaluated corpus, detected protected-fact           |
| (as a universal guarantee)         | contradictions were prevented from entering validated         |
|                                    | analytical output.                                            |
+------------------------------------+---------------------------------------------------------------+
```

### 3.1. Cryptographic Digest & Identity Rules
- **Prohibited**: Asserting that a cryptographic hash establishes "ground truth", "truthfulness", "immutability", or "tamper-proof storage".
- **Approved**: Hash comparison establishes identity and change detection, not the empirical accuracy or real-world truth of the original underlying telemetry.
- **Mandatory Formulations**:
  - `separate SHA-256 evidence and analysis-context identities`
  - `tamper-evident canonical evidence identity`
  - `evidence staleness`
  - `analysis-context staleness`

---

## 4. Commercial System Wording Audits

In documenting commercial deception systems (e.g., Acalvio, Illusive, Thinkst Canary, SentinelOne/Attivo), technical descriptions must reflect only verified public disclosures, documentation, and issued patents.

### 4.1. Thinkst Canary (`COM-003`) Remediation
- **Banned**: *"Generative AI reasoning is deliberately not utilized."* (Improperly infers subjective proprietary intent without documentation).
- **Approved**: *"CloudDecept-style hierarchical generative analysis routing was not located in the reviewed public documentation."*
- **General Principle**: Proprietary engineering internals or unstated future roadmaps are not inferred. Descriptions are confined to verified operational mechanisms disclosed in public manuals, architecture briefs, and published patents.

---

## 5. Empirical Metric Separation (CORE-A)

To eliminate the risk of conflating distinct empirical benchmark observations, all descriptions of CORE-A must present routing counts and invocation reductions as separate measurements:

```
+----------------------------------------------------------------------------------------------------+
| CORE-A EMPIRICAL METRIC SEPARATION                                                                |
+----------------------------------------------------------------------------------------------------+
| 1. INITIAL RULE ROUTING:                                                                           |
|    • 56 out of 72 benchmark sessions (77.78%) were initially routed by har-v1 to RULE_BASED.       |
|    • In the tested execution environment, rule-routed handling completed within 3.83 ms.           |
+----------------------------------------------------------------------------------------------------+
| 2. CLOUD-TIER INVOCATION REDUCTION:                                                                |
|    • CLOUD_ONLY baseline executed: 72 cloud-tier generative invocations.                           |
|    • HIERARCHICAL pipeline executed: 16 cloud-tier generative invocations.                         |
|    • Measured reduction in cloud generative invocations: 77.78% ((72 - 16) / 72).                  |
+----------------------------------------------------------------------------------------------------+
| PROHIBITED PHRASINGS:                                                                              |
|    ✗ "resolving 77.78% of events in <= 3.83 ms"                                                    |
|    ✗ "77.78% attack resolution accuracy"                                                          |
|    ✗ "77.78% API-request reduction"                                                                |
|    ✗ "77.78% cost reduction"                                                                       |
+----------------------------------------------------------------------------------------------------+
```

---

## 6. The Critical-Date Blocker

### 6.1. Nature of the Blocker
No prior-art investigation, novelty analysis, or statutory bar determination can be finalized without authoritative chronological evidence establishing CloudDecept's critical dates.

Under 35 U.S.C. §102(a)(1), patentability is evaluated relative to the effective filing date of the claimed invention, subject to the inventor's one-year grace period under 35 U.S.C. §102(b)(1) for disclosures made by the inventor or obtained directly from the inventor. Outside the United States (e.g., EPO, WIPO PCT), strict absolute novelty applies, where any public disclosure prior to the priority date is novelty-defeating.

### 6.2. Mandatory Inventor Information Required
Before Phase 12 patent drafting or claim scoping may proceed, the inventor(s) must formally furnish records establishing the following chronological milestones:

```
[ ] 1. Earliest conception records (dated design documents, sketches, architecture specs, lab notebooks).
[ ] 2. Earliest reduction-to-practice records (initial working code commits, automated build logs).
[ ] 3. Hackathon submission date and exact materials submitted.
[ ] 4. Hackathon presentation, slide deck, or live demo date and attendees.
[ ] 5. First public GitHub repository exposure (commit timestamps, visibility toggle date from private to public).
[ ] 6. First public video demo or recorded walkthrough release date.
[ ] 7. First paper, poster, abstract, or competition submission date.
[ ] 8. First public post, blog article, social media mention, or forum discussion describing the architecture.
[ ] 9. Any disclosure to third parties, partners, or academic evaluators.
[ ] 10. Confirmation of whether disclosures were subject to Non-Disclosure Agreements (NDAs) or confidentiality obligations.
[ ] 11. Details of any prior patent application, provisional application, or priority filing.
```

> **Governance Directive**: Technical contributors must not estimate, assume, or invent critical dates. Until these facts are formally recorded by patent counsel and the inventors, all prior-art status designations remain subject to: `DATE RELATION REQUIRES INVENTOR/FILING INFORMATION`.
