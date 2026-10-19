# CLOUDDECEPT CORRECTED COMMERCIAL SYSTEM PROFILES (PHASE 11.1)
**Document Identifier**: `CD-PAT-P11.1-04`
**Phase**: Phase 11.1 — Prior-Art Source Integrity Rebuild & Differentiation Revalidation
**Date**: October 19, 2026
**Status**: Authoritative Commercial Reference Profiles

---

## 1. PURPOSE AND VERIFICATION STANDARD

This document re-evaluates the commercial deception landscape based strictly on verified public documentation, product whitepapers, and verified vendor patents.

### Mandatory Fact-Checking Invariant:
Under Phase 11.1 standards, proprietary internal architecture must never be inferred. A statement that a platform "does not use X" must **not** be made solely because reviewed public literature omits X. Instead, the precise formulation:
> *"X was not located in the reviewed public documentation"*

is strictly enforced across all commercial profiles.

---

## 2. VERIFIED COMMERCIAL PROFILES

### COM-001: Acalvio ShadowPlex (Autonomous Deception)
- **Vendor**: Acalvio Technologies, Inc. (Santa Clara, CA).
- **Verified Public Patent Foundation**: US Patent No. 9,756,075 B1 (*"Dynamic hiding of deception mechanism"*).
- **Documented Architecture**:
  - Centralized deception engine orchestrating distributed decoy projection across enterprise on-premises networks and multi-cloud environments (AWS, Azure, GCP).
  - Uses network tunneling (e.g., GRE or VXLAN) to route attacker interactions from local network points of presence to centralized deception centers.
  - Dynamically provisions fake hosts, services, and databases, with automated lure placement across real endpoints.
- **AI & Forensic Pipeline Review**:
  - Employs heuristic profiling and machine learning for network asset discovery and optimal decoy placement.
  - *Pre-generative behavioral complexity scoring (`bcs-v1.1`) to dispatch telemetry between rules and multi-tier LLMs was not located in the reviewed public documentation.*
  - *Deterministic forensic output validation (`fov-v1`) against protected forensic fields was not located in the reviewed public documentation.*
  - *Dual-digest cryptographic separation of evidence vs. context staleness was not located in the reviewed public documentation.*

---

### COM-002: Illusive Networks (Proofpoint Identity Threat Defense)
- **Vendor**: Illusive Networks Ltd. (Acquired by Proofpoint in 2022).
- **Verified Public Patent Foundation**: US Patent No. 10,333,977 B1 (*"Deceiving an attacker who is harvesting credentials"*).
- **Documented Architecture**:
  - Endpoint-centric deception fabric that plants deceptive data (breadcrumbs, fake credentials, browser tokens, mapped network shares) in endpoint memory and local storage.
  - Intercepts read requests directed to credential-holding resources using system hooks deployed by lightweight deceptive agents, returning synthetic credentials.
  - When an attacker utilizes deceptive credentials on the network, centralized detection servers alert the SOC to lateral movement attempts.
- **AI & Forensic Pipeline Review**:
  - Operates primarily through deterministic system hooks and preconfigured credential stores.
  - *Real-time multi-tier generative model escalation ($LOCAL \to CLOUD \to RULE$) was not located in the reviewed public documentation.*
  - *Acyclic fallback capping generative attempts at $\le 2$ with guaranteed terminal rule completion was not located in the reviewed public documentation.*

---

### COM-003: Thinkst Canary & Canarytokens
- **Vendor**: Thinkst Applied Research (South Africa).
- **Documented Architecture**:
  - Employs lightweight, standalone hardware appliances, virtual appliances, and cloud-hosted Canarytokens (e.g., fraudulent AWS API keys, fake Word/PDF documents, DNS canary strings).
  - Designed specifically around a tripwire paradigm: tokens remain inert until an attacker or unauthorized user accesses or attempts to use them.
  - Triggers instant, high-fidelity notification alerts upon lure interaction.
- **AI & Forensic Pipeline Review**:
  - The platform deliberately eschews complex probabilistic AI models in favor of deterministic, zero-false-positive alerts.
  - *Generative AI reasoning, LLM dialogue simulation, and prompt mediation are not utilized in the core alert pipeline.*
  - *Pre-generative multi-factor complexity scoring was not located in the reviewed public documentation.*

---

### COM-004: SentinelOne Singularity Ranger / Attivo Networks ThreatDefend
- **Vendor**: Attivo Networks (Acquired by SentinelOne in 2022).
- **Documented Architecture**:
  - Distributed deception appliances (BOTsink) that intercept unauthorized network probes, SMB scans, and Active Directory queries.
  - Emulates operating systems, network services, and industrial control systems (ICS/SCADA) to engage intruders in deceptive environments.
  - Injects deceptive Active Directory objects and fake credentials to lure attackers away from production servers.
- **AI & Forensic Pipeline Review**:
  - Uses heuristic rule sets and threat intelligence correlation engines to classify attack activity.
  - *Heterogeneous hierarchical LLM dispatch based on mathematical complexity scoring was not located in the reviewed public documentation.*
  - *Programmatic fact containment enforcing a zero-contradiction ceiling against protected forensic fields was not located in the reviewed public documentation.*

---

## 3. COMPARATIVE ARCHITECTURAL AUDIT TABLE

| Capability / Architectural Element | Acalvio ShadowPlex | Illusive / Proofpoint | Thinkst Canary | SentinelOne / Attivo | CloudDecept (`clouddecept-architecture-v1`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Telemetry Reconstruction** | Network tunnel logs / Syslog | Endpoint agent hook events | Webhook / DNS hit logs | Appliance network tap logs | **Canonical Forensic Evidence Envelope (`cfe-v1.1`)** |
| **Dual Cryptographic Digests** | *Not located in reviewed docs* | *Not located in reviewed docs* | *Not located in reviewed docs* | *Not located in reviewed docs* | **Cryptographic Evidence & Context Digests (`cfe-v1.1` / `acx-v1.1`)** |
| **Pre-Generative Model Triage** | *Not located in reviewed docs* | *Not located in reviewed docs* | *Not located in reviewed docs* | *Not located in reviewed docs* | **Deterministic Behavioral Complexity Triage (`bcs-v1.1`, `har-v1`)** |
| **Generative Inference Tiers** | *Not located in reviewed docs* | *Not located in reviewed docs* | *Not utilized* | *Not located in reviewed docs* | **Local Neural (`qwen2.5`) & Cloud Frontier (`gemini-flash`)** |
| **Secret Sanitization** | Static masking | Dynamic hook credential generation | None (inert tokens) | Static masking | **Model-Safe Secret Shielding View (`aev-v1.1`)** |
| **Forensic Fact Containment** | *Not located in reviewed docs* | *Not located in reviewed docs* | *Not located in reviewed docs* | *Not located in reviewed docs* | **Deterministic 18-Field Audit (`fov-v1`)** |
| **Bounded Multi-Tier Failover**| Cluster HA failover | Agent retry failover | Alert retry queue | Appliance cluster failover | **Directed Acyclic Graph Orchestrator (`cto-v1`, $\le 2$ gen tiers)** |
| **Decoy Actuator Boundary** | API deployment controller | Hook manager on endpoint | Static token deployment | Decoy operating system emulation | **Validated Decision-State Boundary + Allowlist (`dde-v1`)** |
| **Telemetry Immutability** | Database log updates | Local event logs | Cloud database log | Local appliance store | **Non-Mutating Closed Loop (Modifies Decoy, Not Past Logs)** |
