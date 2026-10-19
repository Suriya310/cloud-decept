# CLOUDDECEPT COMMERCIAL SYSTEM & PRIOR-ART LANDSCAPE
**Document Identifier**: `CD-PAT-P11-05`
**Phase**: Phase 11 — Prior-Art Search, Differentiation & Novelty-Risk Analysis
**Date**: October 19, 2026
**Status**: Technical Background Baseline

---

## 1. EXECUTIVE SUMMARY

The commercial cybersecurity deception industry has matured over the past decade, moving from static honeypots toward centralized deception fabrics and autonomous decoy distribution. This document audits leading commercial platforms to establish the commercial state of the art and assess how their architectures compare with CloudDecept.

---

## 2. COMMERCIAL PLATFORM PROFILES

### COM-001: Acalvio ShadowPlex (Autonomous Deception)
- **Vendor / Origin**: Acalvio Technologies, Inc. (San Jose, CA).
- **Core Architecture**: Centralized deception platform utilizing patent US10951642B2. Employs "Fluid Deception" to project virtual decoys (hosts, services, databases, serverless functions) into enterprise on-premises and multi-cloud environments.
- **Dynamic Deception Mechanics**:
  - Automatically recommends and provisions decoys based on passive network discovery.
  - Deploys static breadcrumbs and lures across real endpoints to redirect attackers toward shadow decoys.
  - Utilizes heuristics and decision trees to adjust decoy density.
- **Model Utilization**: Employs classical machine learning for network profiling and asset discovery; does **not** employ real-time generative LLM synthesis for dynamic attack interpretation or interactive shell emulation.
- **Forensic Pipeline**: Centralized SIEM/SOAR syslog aggregation; lacks independent cryptographic dual-digest evidence/context hashing.

### COM-002: Illusive Networks / Proofpoint Deception
- **Vendor / Origin**: Illusive Networks Ltd. (Tel Aviv, Israel; acquired by Proofpoint in 2022).
- **Core Architecture**: Endpoint-centric deception fabric operating under patent US11405423B2. Plants deceptive breadcrumbs (passwords, browser cache tokens, network shares, AWS access keys) into endpoint volatile memory and local credential stores.
- **Dynamic Deception Mechanics**:
  - Passive deceptive attack surface management.
  - Triggers alerts upon unauthorized read/use of planted lures.
  - Zero-touch decoys activated only when attacker probes fraudulent network routes.
- **Model Utilization**: Graph algorithms to identify endpoint privilege pathways; no generative AI orchestration or LLM-driven forensic analysis.
- **Control Model**: Agent-managed lure placement; lacks runtime closed-loop telemetry feedback orchestrating multi-tier generative models.

### COM-003: Thinkst Canary / Canarytokens
- **Vendor / Origin**: Thinkst Applied Research (South Africa).
- **Core Architecture**: Distributed lightweight hardware appliances, virtual appliances, and cloud-hosted "Canarytokens" (e.g., fraudulent AWS keys, DNS tokens, fake Word documents with webhook web bugs).
- **Deception Mechanics**:
  - Pure tripwire / dead-drop design: inert lures placed silently in high-value directories or code repositories.
  - High-fidelity single-action alerting: any interaction with a Canary token triggers an immediate high-priority alert.
- **Model Utilization**: None. Explicitly rejects complex machine learning in favor of zero-false-positive deterministic alerts.
- **Forensic Pipeline**: Instant notification webhooks; no interactive adversary engagement, prompt mediation, or multi-turn narrative analysis.

### COM-004: SentinelOne Singularity Ranger / Attivo Networks ThreatDefend
- **Vendor / Origin**: Attivo Networks (acquired by SentinelOne in 2022).
- **Core Architecture**: Network-wide deception fabric (BOTsink appliances) that intercepts lateral movement probes, Active Directory queries, and cloud privilege escalation attempts.
- **Dynamic Deception Mechanics**:
  - Serves decoy Active Directory objects and deceptive LDAP responses.
  - Emulates operating systems and industrial control systems (ICS/SCADA).
- **Model Utilization**: Heuristic threat scoring and rule-based deception playbooks; does not utilize generative LLM cascades or cross-tier model failover.

---

## 3. COMPARATIVE ARCHITECTURAL AUDIT

| Architectural Dimension | Acalvio ShadowPlex | Illusive / Proofpoint | Thinkst Canary | SentinelOne / Attivo | CloudDecept (`clouddecept-architecture-v1`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Telemetry Reconstruction** | Syslog / NetFlow stream | Endpoint agent memory tap | Cloud webhook notification | Network tap / decoy sink | **Canonical Forensic Evidence Envelope (`cfe-v1.1`)** |
| **Tamper-Evident Integrity** | SIEM append-only log | SIEM event log | Webhook payload log | Sensor event store | **Cryptographic Dual-Digest (`cfe-v1.1` & `acx-v1.1`)** |
| **Analysis Dispatch** | Static heuristic rules | Static tripwire rules | Deterministic alerting | Heuristic correlation | **Pre-Generative Deterministic Triage (`bcs-v1.1`, `har-v1`)** |
| **Generative Inference** | None | None | None | None | **Heterogeneous Hierarchical Tiers (Local vs Cloud LLM)** |
| **Secret Sanitization** | Basic log masking | Static lure tokens | None | Basic log masking | **Model-Safe Secret Shielding (`aev-v1.1`)** |
| **Output Fact Verification** | N/A (no generative text) | N/A (no generative text) | N/A (no generative text) | N/A (no generative text) | **Deterministic Fact Containment (`fov-v1`)** |
| **Multi-Tier Failover** | High-availability cluster | Agent retry | Alert queue retry | Cluster failover | **Bounded Acyclic Orchestration (`cto-v1`, $\le 2$ gen tiers)** |
| **Decoy Control Interface** | API provisioning | Endpoint memory write | Inert token deployment | Decoy OS emulation | **Air-Gapped Validated Boundary + Allowlist (`dde-v1`)** |
| **Telemetry Immutability** | Database log updates | Local log rotation | Cloud database log | Local database log | **Closed Loop: Decoy Alteration Without Telemetry Mutation** |

---

## 4. COMMERCIAL DIFFERENTIATION SUMMARY

Commercial platforms fall cleanly into two paradigms:
1. **Deterministic / Static Tripwires** (Thinkst, Illusive): Flawless false-positive control, but unable to interpret complex interactive adversary behaviors or adapt real-time decoy responses.
2. **Enterprise Decoy Fabrics** (Acalvio, Attivo): Comprehensive deployment orchestration, but reliant on static emulations and classical heuristics, lacking generative synthesis and automated multi-tier AI validation.

CloudDecept operates in a fundamentally distinct architectural space:
It does **not** seek to displace decoy provisioning. Rather, it introduces an **evidence-grounded, multi-tier AI triage and containment framework** that safely bridges high-risk generative models with deterministic cybersecurity operations.
