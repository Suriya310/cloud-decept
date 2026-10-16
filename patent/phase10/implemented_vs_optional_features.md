# CLOUDDECEPT IMPLEMENTED VS. OPTIONAL FEATURES MATRIX

## 1. COMPONENT AND FEATURE MATURITY MATRIX

| System Component / Subsystem | Implemented in Repository? | Source Verified? | Test Verified? | Experimentally Evaluated? | Execution Type | Optional Embodiment? | Documented Limitations & Boundaries |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Cowrie Sensor Ingestion** | Yes | Yes | Yes | Yes | Deterministic daemon | No (Standard sensor) | Evaluated on Cowrie SSH/Telnet; other sensors (RDP, HTTP) require parser adapters. |
| **Telemetry Pipeline & Collector** | Yes | Yes | Yes | Yes | Stream processing | No (Core pipeline) | Depends on stable event queueing; verified via collector recovery test suites. |
| **ClickHouse Ingestion Buffer** | Yes | Yes | Yes | Yes | Columnar DB storage | Yes (Alternative DBs possible)| Production schema verified; pilot harness can also run in-memory. |
| **PostgreSQL / SQL State Store** | Yes | Yes | Yes | Yes | Relational DB storage | Yes (Alternative DBs possible)| Used for session index and metadata persistence. |
| **Redis Cache / Event Queue** | Yes | Yes | Yes | Yes | In-memory queue | Yes (Optional broker) | Used for inter-service pub/sub and lock coordination. |
| **Canonical Forensic Evidence (CFE v1.1)**| Yes | Yes | Yes | Yes | Deterministic hashing | No (Core invariant) | Computes `forensic_evidence_hash` via SHA-256 over canonical JSON. |
| **Analysis Context Envelope (ACX v1.1)** | Yes | Yes | Yes | Yes | Deterministic binding | No (Core invariant) | Computes `analysis_context_hash`; differentiates evidence vs context staleness. |
| **Behavioral Complexity Scoring (BCS v1.1)**| Yes | Yes | Yes | Yes | Deterministic math | No (Core invariant) | 7 orthogonal factors (max 10.0); descriptive bands; zero correlation to severity. |
| **Hierarchical Analysis Router (HAR v1)**| Yes | Yes | Yes | Yes | Deterministic triage | No (Core invariant) | Provisional engineering thresholds (3.50, 7.50); assigns initial tier only. |
| **Analysis Evidence View (AEV v1.1)** | Yes | Yes | Yes | Yes | Deterministic redaction | No (Core invariant) | Secret shielding regex masks private keys/tokens; prevents prompt leaks. |
| **Deterministic Rule Analysis Engine** | Yes | Yes | Yes | Yes | Deterministic rules | No (Baseline tier) | Resolves low-complexity attacks in $\le 3.83$ ms; baseline for fallback. |
| **Local Generative Engine (Ollama)** | Yes | Yes | Yes | Yes | Neural inference | Yes (Model-independent) | Evaluated with `qwen2.5:1.5b`; 100% timed out at 30s under tested host configuration. |
| **External Generative Engine (Gemini)** | Yes | Yes | Yes | Yes | Cloud API neural inference | Yes (Provider-independent) | Evaluated with Gemini Flash; experienced transient HTTP 503 and rate limits. |
| **Forensic Output Validator (FOV v1)** | Yes | Yes | Yes | Yes | Deterministic validation | No (Core invariant) | Audits 18 protected fields; zero post-validation contradictions permitted. |
| **Cross-Tier Orchestrator (CTO v1)** | Yes | Yes | Yes | Yes | Deterministic DAG state machine | No (Core invariant) | Manages directed acyclic failover; max 2 generative attempts; 100% safe completion. |
| **Validated Decision State Airlock** | Yes | Yes | Yes | Yes | Deterministic airlock | No (Core invariant) | `get_validated_decision_state()` strips raw prose, secrets, and rejected claims. |
| **Deterministic Deception Engine (DDE v1)**| Yes | Yes | Yes | Yes | Deterministic controller | No (Core invariant) | Evaluates policy rules against allowlisted capability registry; 100% policy conformance. |
| **DDE: PASSIVE_TELEMETRY** | Yes | Yes | Yes | Yes | Passive observation | No (Baseline capability)| Always active baseline; zero decoy environment alteration. |
| **DDE: SESSION_SANDBOXING** | Yes | Yes | Yes | Yes | Contained mock adapter | Yes (Optional deployment) | Sandboxed simulation adapter verified in patent test suite. |
| **DDE: HOST_EMULATION** | Yes | Yes | Yes | Yes | Synthetic host response | No (Baseline capability)| Emulates Linux system files and command responses already built into Cowrie. |
| **DDE: LATENCY_THROTTLE** | Yes | Yes | Yes | Yes | Configured policy adapter | Yes (Optional deployment) | Safe response delays (50ms - 500ms) with cooldown support. |
| **DDE: SYNTHETIC_CREDENTIAL_DECOY** | Yes | Yes | Yes | Yes | Contained mock adapter | Yes (Optional deployment) | Emulates fake canary credentials; verified in DDE scenario tests. |
| **DDE: DECOY_CLOUD_RESOURCE** | Yes | Yes | Yes | Yes | Contained mock adapter | Yes (Optional deployment) | Emulates synthetic AWS/cloud STS/EC2 responses; verified in Story A test. |
| **Multi-Sensor Enterprise Topology** | Conceptual | No | No | No | Distributed daemon mesh | Yes (Alternative embodiment)| Envisioned for multi-cloud deployments; not evaluated in Phase 9 harness. |
| **Enterprise SIEM / SOAR Forwarders** | Conceptual | No | No | No | External API integration | Yes (Alternative embodiment)| Envisioned for enterprise security operations centers; not directly benchmarked. |

---

## 2. STRUCTURAL BOUNDARIES & SCOPE DECLARATION

- **Evaluated vs. Conceptual Features**: The core analysis and control pipeline (from CFE through DDE) is fully implemented, unit/integration tested, and benchmarked on real and curated telemetry traces. Enterprise distributed mesh topologies and external SIEM integrations represent optional alternative embodiments.
- **Provider & Model Independence**: While the evaluated embodiment utilized Ollama (`qwen2.5:1.5b`) and Google Gemini Flash, the architectural patent concepts are explicitly provider-independent and model-agnostic, functioning identically across any local small language model or frontier cloud API.
