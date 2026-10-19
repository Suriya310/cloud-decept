# CLOUDDECEPT VERIFIED PRIOR-ART CLAIM CHARTS (PHASE 11.1)
**Document Identifier**: `CD-PAT-P11.1-07`
**Phase**: Phase 11.1 — Prior-Art Source Integrity Rebuild & Differentiation Revalidation
**Date**: October 19, 2026
**Status**: Authoritative Verified Reference Claim Charts

---

## 1. PURPOSE AND RIGOROUS CHARTER

This document establishes element-by-element comparative claim charts strictly against **independently verified references**. In accordance with Phase 11.1 directives:
- Only primary sources whose publication numbers, titles, and technical disclosures were verified are included.
- Each chart distinguishes what the reference **actually teaches** (with exact paragraph, column, claim, or section citations) from CloudDecept's technical implementation.
- No artificial differences or invented prior-art limitations are introduced.
- Differences are articulated based on functional architecture and concrete data flows, rather than mere variations in terminology.

---

## 2. CHART 1: CISCO (US20240333765A1)

**Citation**: US 2024/0333765 A1 (Cisco Technology, Inc. / McGrew, Latapie, Anderson)
**Publication Date**: October 3, 2024 | **Filing Date**: December 21, 2023 | **Priority Date**: March 31, 2023
**Verified Focus**: Method for using generative Large Language Models (LLM) for cybersecurity deception and honeypots.

| CloudDecept Element | What US20240333765A1 Actually Teaches | CloudDecept Implementation (`clouddecept-architecture-v1`) | Actual Technical Distinction |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Canonical Forensic Evidence & Dual Cryptographic Digests** | **Teaches**: Collecting attacker interaction data from honeypot components (Paras [0015], [0048]). Lacks structured canonical evidence reconstruction or cryptographic hashing. | Reconstructs telemetry into a canonical forensic evidence record (`cfe-v1.1`) with a SHA-256 evidence digest, separate from an independent SHA-256 analysis context digest (`acx-v1.1`), enabling evidence-stale vs context-stale differentiation. | Cisco records interaction telemetry as standard operational log data; it does not compute dual independent cryptographic digests or track staleness across separate evidence and configuration identities. |
| **E5 – E8: Pre-Generative Complexity Scoring & Rule Tier Triage** | **Teaches**: Providing attacker queries to an LLM to generate deceptive responses (Claim 1, Paras [0020]-[0025]). Does not teach pre-generative mathematical complexity scoring. | Computes a scalar behavioral complexity score (`bcs-v1.1`) across seven objective telemetry factors *prior* to model invocation, routing routine attacks ($BCS < 3.50$, 77.78% of corpus) to deterministic rules executing in $\le 3.83$ ms. | Cisco dispatches interactions directly to the LLM; it does not perform pre-generative mathematical triage that bypasses neural inference for low-complexity sessions. |
| **E9 – E10: Local & Cloud Generative Tiers** | **Teaches**: Executing generative LLMs on local servers or cloud networks (Paras [0022], [0035]). | Supports heterogeneous tiers: local Ollama (`qwen2.5:1.5b`) and external cloud (`gemini-flash-latest`). | **Direct Overlap on Concept**: Both systems utilize local and cloud generative models to analyze or generate deception. |
| **E11 – E12: Model-Safe Secret Shielding View** | **Teaches**: Maintaining internal realism of generated responses (Para [0045]). Does not disclose programmatic regex secret masking. | Programmatically strips customer secrets, credentials, and PEM keys via regex into synthetic placeholders (`aev-v1.1`) while strictly preserving command syntax. | Cisco does not disclose an intermediate model-safe sanitization view preserving syntax while shielding credentials prior to model ingestion. |
| **E13 – E16: Deterministic Forensic Output Validation (FOV)** | **Teaches**: Monitoring interactions to determine if deception engaged the attacker (Para [0052]). Does not teach validating model output against ground truth. | Deterministically audits 18 protected forensic fields (`fov-v1`) with zero permitted contradictions; overrides minor discrepancies and quarantines unverified claims. | Cisco streams LLM responses without deterministic verification against ground-truth event records; CloudDecept subordinates model assertions to authoritative evidence fields. |
| **E17 – E20: Bounded Acyclic Multi-Tier Orchestrator (CTO)** | **Teaches**: Feeding telemetry back to retrain or fine-tune the LLM (Claim 8, Para [0060]). Lacks multi-tier fallback state machines. | Manages a bounded DAG state machine (`cto-v1`) capped at $\le 2$ generative attempts, falling back to deterministic rules upon failure. | Cisco uses telemetry for offline model retraining; CloudDecept manages online acyclic runtime failover terminating in deterministic rules. |
| **E21 – E23: Validated Decision-State Boundary & Allowlist** | **Teaches**: Directly deploying LLM-generated deceptive files, configurations, or responses (Claim 1). | Interposes a validated decision-state boundary that strips raw model text and drives an allowlisted capability registry (`dde-v1`). | Cisco directly deploys generative model output; CloudDecept isolates generative text from the actuator via a structured decision-state boundary and allowlist. |

---

## 3. CHART 2: FRUGALGPT (NPL-001 / CHEN ET AL. 2023)

**Citation**: arXiv:2305.05176 [cs.LG] (Stanford University / Lingjiao Chen, Matei Zaharia, James Zou)
**Publication Date**: May 9, 2023
**Verified Focus**: Multi-LLM cascade routing to reduce cost and latency across generic NLP queries.

| CloudDecept Element | What FrugalGPT Actually Teaches | CloudDecept Implementation (`clouddecept-architecture-v1`) | Actual Technical Distinction |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Forensic Evidence & Cryptographic Digests** | **Teaches**: Processing natural language task prompts (trivia, classification). Silent on forensic data or cryptographic digests. | Reconstructs ordered security telemetry into canonical forensic envelopes bound to dual SHA-256 digests. | FrugalGPT is a generic NLP query system; it does not process security telemetry or maintain cryptographic evidence envelopes. |
| **E5 – E8: Pre-Generative Triage vs. Post-Query Cascade** | **Teaches**: An **LLM Cascade** that queries a cheap model first, evaluates the generated output's quality using a scoring function, and escalates to a larger model if quality is inadequate (Sec 3, Fig 2). | Evaluates a multi-factor mathematical complexity score (`bcs-v1.1`) directly from telemetry *prior to querying any model*, routing 77.78% of events to deterministic rules. | FrugalGPT's primary cascade occurs *after* invoking an initial model based on response evaluation; CloudDecept triages *before* invoking any model, completely bypassing neural inference for routine events. |
| **E9 – E10: Multi-Model Tiers** | **Teaches**: Cascading across small models (GPT-J) and large models (GPT-4) to optimize cost-accuracy frontiers (Sec 4). | Evaluates local models (`qwen2.5`) and cloud frontier models (`gemini-flash`). | **Direct Overlap on Concept**: Both architectures employ heterogeneous model tiers of varying compute/cost footprints. |
| **E13 – E16: Output Validation** | **Teaches**: A scoring function that predicts answer correctness to decide whether to stop the cascade or call the next model (Sec 3.2). | Deterministic, non-AI programmatic validation (`fov-v1`) auditing 18 protected forensic fields against canonical evidence. | FrugalGPT uses heuristic/probabilistic scoring functions to decide model escalation; CloudDecept programmatically enforces deterministic factual compliance with ground truth. |
| **E17 – E20: Bounded Failover & Terminal Rule Fallback** | **Teaches**: Cascades terminate on the most capable model ($M_K$) in the chain (Sec 3.1). | Orchestrates a DAG state machine with a hard cap of $\le 2$ generative attempts that terminates in deterministic rule fallback. | FrugalGPT terminates on the highest generative model; CloudDecept terminates failed or unverified executions in a **deterministic rule engine**. |
| **E21 – E23: Decoy Actuation & Feedback** | **Teaches**: Returning text answers to users. No environment actuation. | Interposes an allowlisted deception controller (`dde-v1`) that reconfigures external decoys without mutating logs. | Completely absent from FrugalGPT. |

---

## 4. CHART 3: NEMO GUARDRAILS (NPL-003 / REBEDEA ET AL. 2023)

**Citation**: EMNLP 2023 / arXiv:2310.10501 [cs.CL] (NVIDIA / Rebedea et al.)
**Publication Date**: October 16, 2023
**Verified Focus**: Toolkit for controllable and safe LLM applications using programmable rails (Colang).

| CloudDecept Element | What NeMo Guardrails Actually Teaches | CloudDecept Implementation (`clouddecept-architecture-v1`) | Actual Technical Distinction |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Forensic Evidence & Dual Digests** | **Teaches**: Managing multi-turn conversational dialogue turns. Silent on security telemetry or cryptographic digests. | Reconstructs honeypot telemetry into canonical evidence bound to dual independent cryptographic digests. | NeMo operates on conversational chat transcripts; it does not maintain canonical forensic telemetry or cryptographic evidence/context digests. |
| **E5 – E8: Pre-Generative Triage & Rule Engine** | **Teaches**: Defining dialogue flows in Colang that can trigger hardcoded responses or route conversation steps (Sec 2, 3). | Calculates deterministic behavioral complexity (`bcs-v1.1`) to route security events between rules and multi-tier models. | NeMo manages dialogue state transitions based on semantic intent; CloudDecept calculates multi-factor complexity over telemetry dimensions. |
| **E11 – E12: Secret Shielding** | **Teaches**: Input rails can intercept user prompts and apply regex masking for sensitive personal data (Sec 3.1). | Implements specialized model-safe secret shielding (`aev-v1.1`) redacting credentials while preserving command syntax. | NeMo supports general PII masking; CloudDecept preserves structural command syntax and targets for security telemetry analysis. |
| **E13 – E16: Output Validation (FOV)** | **Teaches**: Output rails and fact-checking rails that evaluate whether model output complies with guidelines or factual context, using Colang rules, vector embeddings, or secondary LLM calls (Sec 3.3). | Deterministically audits 18 protected forensic fields extracted directly from canonical evidence, enforcing zero permitted contradictions. | NeMo fact-checking is conversational and often relies on secondary LLMs; CloudDecept executes deterministic, programmatic field-level audits against raw telemetry ground truth. |
| **E17 – E20: Cross-Tier Failover** | **Teaches**: If a rail is violated, the system can block the response or return a predefined refusal message (Sec 2.2). | Orchestrates cross-tier fallback across local LLM, cloud LLM, and rule-based analysis with guaranteed completion. | NeMo halts or refuses output; CloudDecept falls back across heterogeneous execution tiers to produce a complete validated analytical state. |
| **E21 – E23: Deception Actuator Boundary** | **Teaches**: Executing predefined Python actions based on dialogue state. | Interposes a validated decision-state boundary that strips generative prose and triggers an allowlisted deception registry (`dde-v1`). | NeMo triggers arbitrary external tools via Python code; CloudDecept strictly gates a safety-classified cyber-deception capability registry. |

---

## 5. CHART 4: QUALCOMM (US20170134405A1)

**Citation**: US 2017/0134405 A1 (Qualcomm Incorporated / Ahmadzadeh et al.)
**Publication Date**: May 11, 2017 | **Filing Date**: November 9, 2015
**Verified Focus**: Dynamic honeypot system for mobile computing devices based on behavioral triggers.

| CloudDecept Element | What US20170134405A1 Actually Teaches | CloudDecept Implementation (`clouddecept-architecture-v1`) | Actual Technical Distinction |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Canonical Forensic Evidence & Dual Digests** | **Teaches**: Logging device behaviors and interactions in local memory/registers (Paras [0035]-[0040]). | Generates canonical forensic evidence envelopes bound to dual independent SHA-256 digests. | Qualcomm logs device events; it does not reconstruct canonical forensic envelopes or maintain separate evidence and context digests. |
| **E5 – E8: Behavioral Complexity Scoring** | **Teaches**: Evaluating application behaviors to predict triggering conditions for honeypots (Claim 1, Paras [0045]-[0050]). | Calculates a scalar behavioral complexity score (`bcs-v1.1`) across seven objective telemetry factors orthogonal to threat severity. | Qualcomm assesses behavioral risk to trigger honeypot activation; it does not calculate complexity to triage across heterogeneous generative AI models. |
| **E9 – E12: Generative Inference & Secret Shielding** | **Teaches**: Predates modern LLMs (2015 filing). No neural generative language model utilization. | Utilizes local and cloud generative LLMs with regex-based model-safe secret shielding (`aev-v1.1`). | Generative language models and model-safe secret shielding are absent from Qualcomm. |
| **E13 – E16: Output Validation (FOV)** | **Teaches**: N/A (no generative text generated). | Programmatically validates candidate assertions against 18 protected forensic fields. | Absent from Qualcomm. |
| **E21 – E23: Deception Actuation & Closed Loop** | **Teaches**: Dynamically reconfiguring honeypot configurations, activating fake files, or altering device operating states based on behavioral triggers (Claim 1). | Mediates decoy reconfiguration through a validated decision-state boundary and allowlisted registry (`dde-v1`), preserving immutable logs. | Qualcomm dynamically alters device states based on heuristic triggers; CloudDecept drives an allowlisted registry strictly from verified analytical states. |

---

## 6. CHART 5: ACALVIO TECHNOLOGIES (US9756075B1 — REPLACEMENT PAT-005-CORR)

**Citation**: US 9,756,075 B1 (Acalvio Technologies Inc. / Gopalakrishna, Desai, Sama, Narasimhan)
**Grant Date**: September 5, 2017 | **Filing Date**: November 22, 2016
**Verified Focus**: Dynamic hiding of deception mechanisms on a network.

| CloudDecept Element | What US9756075B1 Actually Teaches | CloudDecept Implementation (`clouddecept-architecture-v1`) | Actual Technical Distinction |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Forensic Evidence & Dual Digests** | **Teaches**: Detecting network scans and monitoring probes against projected IP/MAC addresses (Col 4-6). | Reconstructs ordered telemetry into canonical forensic evidence envelopes with dual independent SHA-256 digests. | Acalvio monitors scan activity against projected IP addresses; it does not maintain canonical evidence envelopes or dual cryptographic digests. |
| **E5 – E8: Pre-Generative Triage & Complexity** | **Teaches**: Determining whether to hide a deception mechanism based on scan characteristics (Col 7-8). | Computes scalar complexity (`bcs-v1.1`) across 7 orthogonal factors to route between deterministic rules and generative models. | Acalvio evaluates scan packets to trigger decoy concealment; it does not evaluate complexity to triage generative AI models. |
| **E9 – E20: Generative Inference, FOV & CTO** | **Teaches**: Entirely deterministic networking logic (tunneling, ARP suppression, IP manipulation). No generative language models. | Integrates heterogeneous generative tiers (local/cloud), deterministic fact containment (`fov-v1`), and bounded DAG fallback (`cto-v1`). | Generative model inference, secret shielding, forensic fact containment, and cross-tier model failover are absent from Acalvio. |
| **E21 – E23: Decoy Actuation & Closed Loop** | **Teaches**: Dynamically hiding deception mechanisms from network scans by dropping or altering network responses (Claim 1). | Selects parameterized capabilities from an allowlisted registry (`dde-v1`) based on validated analytical decision states. | Acalvio controls network-level packet responses; CloudDecept drives an allowlisted capability registry based on verified multi-tier AI analyses. |

---

## 7. CHART 6: ILLUSIVE NETWORKS (US10333977B1 — REPLACEMENT PAT-006-CORR)

**Citation**: US 10,333,977 B1 (Illusive Networks Ltd. / Shamul, Lasry, Segev, Natan)
**Grant Date**: June 25, 2019 | **Filing Date**: August 23, 2018
**Verified Focus**: Deceiving an attacker who is harvesting credentials on endpoint computers.

| CloudDecept Element | What US10333977B1 Actually Teaches | CloudDecept Implementation (`clouddecept-architecture-v1`) | Actual Technical Distinction |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Forensic Evidence & Dual Digests** | **Teaches**: Hooking read requests on endpoint credential stores and logging access attempts (Col 3-5). | Reconstructs interactive sessions into canonical forensic evidence bound to dual independent SHA-256 digests. | Illusive hooks OS API calls; it does not maintain canonical evidence records or dual cryptographic digests. |
| **E5 – E8: Complexity Scoring & Triage** | **Teaches**: Deterministic hook triggers returning synthetic credentials when specific processes attempt reads (Col 4-6). | Calculates multi-factor complexity (`bcs-v1.1`) to dispatch telemetry across heterogeneous analysis tiers. | Illusive uses API hooks to trigger credential injection; it does not compute behavioral complexity to triage AI models. |
| **E9 – E20: Generative AI, FOV & CTO** | **Teaches**: Delivers pre-generated deceptive content from a predefined database (Col 5). No generative language models. | Analyzes attacks using local/cloud generative models, secret shielding (`aev-v1.1`), FOV verification, and CTO fallback. | Generative language models, output validation, and cross-tier AI orchestration are absent from Illusive. |
| **E21 – E23: Decoy Actuation & Feedback** | **Teaches**: Deceptive content provider injects fake credentials into malicious read responses (Claim 1). | Actuates parameterized capabilities via an allowlisted registry (`dde-v1`) derived strictly from validated decision states. | Illusive injects credentials via endpoint API hooks; CloudDecept reconfigures decoy sensors based on verified analytical decision states. |
