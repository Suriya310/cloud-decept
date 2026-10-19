# CLOUDDECEPT HIGH-RELEVANCE PRIOR-ART CLAIM CHARTS
**Document Identifier**: `CD-PAT-P11-08`
**Phase**: Phase 11 — Prior-Art Search, Differentiation & Novelty-Risk Analysis
**Date**: October 19, 2026
**Status**: Adversarial Technical Analysis

---

## 1. PURPOSE & SCOPE

This document constructs detailed technical claim comparison charts against the four (4) references posing the greatest adversarial overlap to CloudDecept's proposed invention disclosure:
1. **PAT-001**: US20240333765A1 (Cisco Technology, Inc.)
2. **NPL-001**: FrugalGPT (Chen, Zaharia, Zou — arXiv:2305.05176)
3. **NPL-003**: NeMo Guardrails (Rebedea et al. — NVIDIA, arXiv:2310.10501)
4. **PAT-002**: US20170134405A1 (Qualcomm Inc.)

---

## 2. CLAIM CHART 1: PAT-001 (US20240333765A1 — CISCO)

**Title**: *Method for Using Generative Large Language Models (LLM) for Cybersecurity Deception and Honeypots*
**Assignee**: Cisco Technology, Inc.
**Priority Date**: March 31, 2023 | **Publication Date**: October 3, 2024

| CloudDecept Element | Relevant Disclosure in US20240333765A1 | Overlap Assessment | Distinguishing Technical Deficiencies in Prior Art |
| :--- | :--- | :--- | :--- |
| **E1 / E2: CFE & Cryptographic Digest** | Discloses collecting telemetry from honeypots (IP packets, attacker requests). Lacks structured canonical evidence reconstruction or cryptographic digest computation. | **PARTIAL** | Cisco logs raw interactions; does **not** generate immutable canonical evidence envelopes or compute SHA-256 evidence digests. |
| **E3 / E4: ACX Context Digest & Staleness** | Silent on configuration context hashing or evidence-stale vs context-stale differentiation. | **NO** | Cisco does not track independent configuration digests or differentiate session staleness from policy staleness. |
| **E5 / E6: BCS Behavioral Complexity** | Mentions evaluating attacker sophistication via LLM prompts. Lacks pre-generative mathematical complexity scoring. | **NO** | Cisco relies on the LLM itself to assess the attacker; lacks deterministic multi-factor scoring orthogonal to threat severity. |
| **E7 / E8: HAR Pre-Generative Triage & Rule Tier** | Discloses sending attacker requests to generative LLMs. Does not disclose pre-generative triage routing 77.78% of events to deterministic rules. | **NO** | In Cisco, the LLM is the core engine for generating deception assets; it lacks a triaged heterogeneous pipeline with sub-4ms rule resolution. |
| **E9 / E10: Local & Cloud LLM Execution** | Discloses using generative LLMs (can be hosted locally or cloud-hosted) to generate fake system responses, network assets, and lures. | **YES (DIRECT)** | Direct overlap on the general use of LLMs for honeypot interaction and decoy asset creation. |
| **E11 / E12: AEV Secret Shielding** | Mentions maintaining deceptive environment consistency. Silent on programmatic regex token redaction protecting customer secrets. | **NO** | Cisco does not disclose an intermediate model-safe sanitization view preserving syntax while shielding credentials. |
| **E13 – E16: FOV Output Validation** | Discloses monitoring interactions to see if deception succeeded. Silent on deterministic fact checking against protected forensic fields. | **NO** | Cisco allows the LLM to freely synthesize deceptive responses; lacks deterministic output validation or a zero-contradiction ceiling. |
| **E17 – E20: CTO Bounded Acyclic Fallback** | Discloses updating or fine-tuning the LLM based on interaction feedback. Silent on bounded multi-tier fallback terminating in rules. | **NO** | Cisco lacks DAG failover ($LOCAL \to CLOUD \to RULE$) capped at $\le 2$ attempts with guaranteed deterministic completion. |
| **E21 / E22: DDE Airlock & Allowlist Registry** | Discloses deploying LLM-generated deceptive network information. Generates responses directly without an allowlisted capability registry. | **NO** | Cisco exposes the honeypot to direct LLM generative outputs; lacks a validated decision-state airlock or safety-classified capability registry. |
| **E23: Non-Mutating Closed-Loop Telemetry** | Discloses using interaction telemetry to retrain/update the LLM. Modifies the model weights rather than strictly altering the decoy environment. | **PARTIAL** | Cisco updates the model in an open feedback loop; CloudDecept alters the external decoy environment while keeping historical evidence immutable. |

---

## 3. CLAIM CHART 2: NPL-001 (FRUGALGPT — CHEN ET AL. 2023)

**Title**: *FrugalGPT: How to Use Large Language Models While Reducing Cost and Improving Performance*
**Authors**: Lingjiao Chen, Matei Zaharia, James Zou (Stanford University)
**Publication**: arXiv:2305.05176 [cs.LG], May 9, 2023

| CloudDecept Element | Relevant Disclosure in FrugalGPT | Overlap Assessment | Distinguishing Technical Deficiencies in Prior Art |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Forensic Evidence & Dual Digests** | Operates on generic NLP prompts (trivia, reading comprehension, code generation). Silent on cybersecurity telemetry or digests. | **NO** | FrugalGPT is a general-purpose NLP prompt cascade; lacks forensic envelope reconstruction, evidence hashing, or staleness tracking. |
| **E5 – E7: Pre-Generative Triage (BCS / HAR)** | Uses prompt characteristics (length, embeddings) in some cascade variants, but primary routing is **post-query cascade**: call small model first, score output quality, then escalate. | **PARTIAL** | FrugalGPT cascades *after* invoking an initial model based on response quality/confidence; CloudDecept performs *pre-generative* deterministic triage before invoking any model. |
| **E8: Deterministic Rule Analysis Tier** | FrugalGPT cascades exclusively across generative LLMs (e.g., GPT-J $\to$ J1-Grande $\to$ GPT-4). Lacks a deterministic rule tier. | **NO** | FrugalGPT has no rule-based engine that resolves the majority of inputs with 0 token cost and sub-4ms execution. |
| **E9 / E10: Local & Cloud Model Execution** | Discloses querying cheaper/smaller models first (local/open-source) and escalating to expensive frontier models (cloud-hosted GPT-4). | **YES (DIRECT)** | Direct overlap on cascading inference across heterogeneous model capabilities to optimize cost and latency. |
| **E11 / E12: Secret Shielding (AEV)** | Operates on plain-text NLP queries. Silent on credential masking or secret protection. | **NO** | FrugalGPT does not sanitize or shield sensitive enterprise secrets prior to cloud dispatch. |
| **E13 – E16: Output Validation (FOV)** | Evaluates output quality using a scoring function (e.g., probability score or separate evaluator model). | **PARTIAL** | FrugalGPT uses heuristic quality scoring for escalation; it does **not** perform deterministic fact containment against protected ground-truth event fields. |
| **E17 – E20: Bounded Acyclic Orchestration (CTO)** | Discloses a cascade chain ($M_1 \to M_2 \to \dots \to M_K$). If $M_K$ fails or is unsatisfactory, returns $M_K$ output. | **PARTIAL** | FrugalGPT terminates on the most expensive generative model; CloudDecept enforces bounded DAG failover terminating in **deterministic rule fallback**. |
| **E21 – E23: Deception Control & Closed Loop** | Pure text generation system. No actuator, honeypot, or physical/cyber environment alteration. | **NO** | Completely absent from FrugalGPT. |

---

## 4. CLAIM CHART 3: NPL-003 (NEMO GUARDRAILS — REBEDEA ET AL. 2023)

**Title**: *NeMo Guardrails: A Toolkit for Controllable and Safe LLM Applications with Programmable Rails*
**Assignee / Authors**: NVIDIA Corporation (Rebedea et al.)
**Publication**: arXiv:2310.10501 [cs.CL], October 16, 2023

| CloudDecept Element | Relevant Disclosure in NeMo Guardrails | Overlap Assessment | Distinguishing Technical Deficiencies in Prior Art |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Forensic Evidence & Dual Digests** | Operates on conversational dialogue turns. Silent on forensic telemetry, event timelines, or cryptographic digests. | **NO** | NeMo Guardrails lacks canonical forensic evidence structures, SHA-256 evidence digests, or configuration context hashing. |
| **E5 – E8: Pre-Generative Triage (BCS / HAR)** | Intercepts prompts using Colang flow definitions. Can route to canned responses, but lacks behavioral complexity scoring for cybersecurity telemetry. | **PARTIAL** | NeMo routes conversational dialogue using semantic intent classification; CloudDecept calculates deterministic multi-factor behavioral complexity over forensic artifacts. |
| **E9 – E12: Generative Tiers & Secret Shielding** | Calls LLMs to generate dialogue responses. Supports input rails that can mask PII (personally identifiable information). | **PARTIAL** | NeMo supports general PII masking; CloudDecept implements specialized cybersecurity secret shielding (`aev-v1.1`) preserving command syntax while redacting tokens. |
| **E13 – E16: Forensic Output Validation (FOV)** | Discloses "Output Rails" and "Fact Checking Rails" where a secondary LLM verifies if the primary LLM response is grounded in retrieved context. | **PARTIAL** | NeMo relies on **secondary LLMs** to fact-check responses (introducing latency and recursive hallucination risk); CloudDecept executes **deterministic, programmatic field verification** against 18 protected forensic fields with zero LLM calls. |
| **E17 – E20: Cross-Tier Failover (CTO)** | If output rail fails, returns a canned refusal message (e.g., "I cannot answer this"). Lacks multi-tier model escalation DAGs. | **PARTIAL** | NeMo blocks or halts conversation; CloudDecept seamlessly fails over between local LLM, cloud LLM, and rule-based analysis with guaranteed completion. |
| **E21 – E22: Airlock & Capability Allowlist** | Executes conversational actions via predefined Python actions. | **PARTIAL** | NeMo executes general dialogue actions; CloudDecept interposes an airlock that strips natural language prose and drives a safety-classified cyber-deception capability registry. |
| **E23: Closed-Loop Decoy Alteration** | Conversational dialogue feedback only. No decoy or honeypot environment mutation. | **NO** | NeMo has no concept of decoy environment reconfiguration or non-mutating forensic feedback loops. |

---

## 5. CLAIM CHART 4: PAT-002 (US20170134405A1 — QUALCOMM)

**Title**: *Dynamic Honeypot System*
**Assignee**: Qualcomm Inc.
**Priority Date**: November 9, 2015 | **Publication Date**: May 11, 2017

| CloudDecept Element | Relevant Disclosure in US20170134405A1 | Overlap Assessment | Distinguishing Technical Deficiencies in Prior Art |
| :--- | :--- | :--- | :--- |
| **E1 – E4: Forensic Evidence & Dual Digests** | Logs application events and system states. Lacks canonical forensic reconstruction, tamper-evident evidence digests, or context digests. | **NO** | Qualcomm monitors local mobile device behavior; does not construct canonical forensic evidence envelopes or compute cryptographic digests. |
| **E5 – E8: BCS & Pre-Generative Triage** | Evaluates application behavior to predict triggering conditions. Uses rule-based classifiers on device features. | **PARTIAL** | Qualcomm assesses application risk to trigger honeypot states; it does **not** calculate multi-factor behavioral complexity to triage across heterogeneous generative AI models. |
| **E9 – E12: Generative Inference & Secret Shielding** | Predates modern generative LLMs (2015 priority). No neural language model generation. | **NO** | Completely absent from Qualcomm. |
| **E13 – E16: Output Validation (FOV)** | N/A (no generative text produced). | **NO** | Absent. |
| **E17 – E20: Cross-Tier Failover (CTO)** | May switch device security profiles. Silent on cross-tier AI orchestration. | **NO** | Absent. |
| **E21 – E22: Capability Registry (DDE)** | Dynamically alters operating states or activates simulated honey-files/honey-services based on behavioral triggers. | **PARTIAL** | Qualcomm alters device configurations based on heuristic triggers; CloudDecept drives an allowlisted capability registry strictly from a validated decision state derived from validated generative models. |
| **E23: Non-Mutating Closed-Loop Feedback** | Senses new behavior from the altered environment. Logs interactions. | **PARTIAL** | General closed-loop monitoring concept; lacks the forensic tamper-evident constraints and AI mediation of CloudDecept. |

---

## 6. KEY TAKEAWAYS FROM HIGH-RELEVANCE CHARTS

1. **Broad Generative Deception is Known**: Cisco (PAT-001) discloses the broad concept of using an LLM to generate honeypot assets and deceptive interactions. Broad claims directed merely to "a honeypot using an LLM" are vulnerable to rejection under 35 U.S.C. § 102/103.
2. **Model Cascades are Known**: FrugalGPT (NPL-001) and RouteLLM (NPL-002) disclose cascading queries across small and large models to optimize cost.
3. **LLM Guardrails are Known**: NeMo Guardrails (NPL-003) discloses intercepting LLM outputs to verify adherence to rules.
4. **CloudDecept's Unanticipated Combinations**:
   - What **none** of these references disclose is the integrated combination of:
     1. Pre-generative deterministic forensic triage (`bcs-v1.1` + `har-v1`);
     2. Tamper-evident dual-digest integrity (`cfe-v1.1` + `acx-v1.1`);
     3. Deterministic ground-truth fact containment (`fov-v1`) without secondary LLM calls;
     4. Bounded acyclic multi-tier failover terminating in deterministic rules (`cto-v1`); and
     5. Air-gapped allowlisted deception control (`dde-v1`) that alters the decoy without mutating historical telemetry.
