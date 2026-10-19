# CLOUDDECEPT TECHNICAL BOUNDARIES & LIMITATIONS SPECIFICATION

## 1. EXPERIMENTAL DESIGN & CORPUS BOUNDARIES

### Corpus Scale and Composition
- The controlled comparative evaluation in Phase 9B was conducted across the registered `cd-eval-v1.1` benchmark dataset comprising exactly 72 sessions.
- While the corpus intentionally spans 6 major attack categories (Web Application Exploits, Cloud Credential Harvesting, SSH Brute Force & Reconnaissance, Lateral Movement, Ransomware Staging, and Multi-Stage APT Campaigns), 57 of these sessions are synthetic curated traces designed to represent specific attack vectors, while 15 are sanitized historical captures from real Cowrie honeypot deployments.
- The 15 historical captures reflect a subset of real-world traffic; broader evaluation against thousands of concurrent uncurated live Internet attacks is necessary to observe long-term statistical drift.

### Temporal Granularity Limitations
- In the 15 historical Cowrie sessions, raw flat command logs lacked per-command millisecond timestamp granularity. While absolute command execution sequence ordering and overall session duration were strictly preserved and normalized, intra-command latency variance could not be modeled for those historical sessions.

---

## 2. HARDWARE & LOCAL INFERENCE LIMITATIONS

### Local Model Timeout Characteristics
- In the evaluated environment, the local generative model (Ollama `qwen2.5:1.5b`) exhibited a 100% timeout rate (16/16 attempts in Hierarchical, 72/72 in Local-Only) under a frozen 30.0-second timeout.
- The root cause was the combination of large, multi-kilobyte forensic context envelopes (containing extensive command histories and normalized event parameters) and execution on a shared host without high-throughput GPU acceleration.
- Consequently, current experimental evidence **does not support claims of local model execution efficiency, speedup, or generation quality parity**.
- The empirical value of this finding lies strictly in demonstrating the operational necessity of the Cross-Tier Orchestrator's automated timeout detection, cross-tier escalation, and deterministic fallback mechanisms.

### Worker-Pool Latency Distortion
- In `LOCAL_ONLY`, observed session completion latencies clustered around 30s, 60s, 90s, and 120s due to worker-pool thread queueing behind timed-out requests. These durations reflect queueing effects rather than iterative inference.

---

## 3. PROVIDER DEPENDENCIES & CLOUD BEHAVIOR

### Transient Cloud Instability
- External cloud inference (Google Gemini Flash) experienced transient HTTP 503 (Service Unavailable) conditions and HTTP 429 rate-limiting during high-throughput benchmark runs.
- Although CloudDecept's internal provider architecture successfully mitigated these errors via automatic failover to `gemini-flash-lite-latest`, external cloud dependencies inherently introduce network latency and availability variance that cannot be eliminated by the local architecture alone.

### Physical Request Instrumentation Gap
- The reduction in external cloud traffic was measured as a **77.78% reduction in cloud-tier invocations** (16 invocations in Hierarchical vs 72 in Cloud-Only).
- The estimated physical HTTP requests ($\approx 144$ vs $\approx 32$) represent an **architectural inference** derived from provider retry/failover logic and were not captured via raw network socket instrumentation.

---

## 4. METRIC & TAXONOMY EVALUATION LIMITATIONS

### Strict Intent Accuracy Mismatch
- Strict intent accuracy was low ($\le 16.90\%$ in Cloud-Only, $4.23\%$ in Hierarchical) due to a rigid exact-match evaluation rubric against standardized taxonomy keywords (e.g., model prose descriptions such as "credential access and lateral spread" failed exact-string equality checks against `CREDENTIAL_ACCESS`).
- Therefore, current experimental data **does not establish generative intent interpretation quality**.

### MITRE Precision Metric Artifact
- Under the frozen metric specification (`phase9b-metric-spec-v1.1`), empty predicted MITRE sets were assigned a precision of 1.0 to avoid division-by-zero errors. Citing precision without considering prediction coverage ($0\%$ for Rule/Local, $12.50\%$ for Hierarchical, $41.67\%$ for Cloud-Only) would be misleading.

---

## 5. SCOPE OF ADAPTIVE DECEPTION (DDE) CLAIMS

### Contained Simulation vs. Live Production Deployment
- The Deterministic Deception Engine (DDE v1) was evaluated across 16 preregistered policy test scenarios, achieving 100% policy conformance.
- However, all evaluated capabilities operated within contained honeypot boundaries, mock adapters, or synthetic responses (e.g., dry-run credential planting, simulated cloud metadata responses).
- Current experiments **do not establish increased attacker dwell time, deception longevity, or behavioral manipulation of live human adversaries** in production environments. Claims of live attacker engagement improvement or dwell-time extension are classified as **NOT EMPIRICALLY ESTABLISHED**.

---

## 6. PARAMETER & THRESHOLD CALIBRATION

### Provisional Nature of HAR Thresholds
- The BCS routing thresholds ($BCS < 3.50 \implies \text{RULE}$, $3.50 \le BCS < 7.50 \implies \text{LOCAL}$, $BCS \ge 7.50 \implies \text{CLOUD}$) represent provisional engineering values calibrated for the evaluated corpus.
- They are not claimed to be mathematically optimal constants across all threat environments.
