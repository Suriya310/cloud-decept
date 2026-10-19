# CLOUDDECEPT EXPERIMENTAL EVIDENCE & LIMITATIONS

## 1. CONTROLLED COMPARATIVE BENCHMARK OVERVIEW (PHASE 9B / 9B.3)

The experimental evaluation of the frozen CloudDecept architecture (`clouddecept-architecture-v1`, commit `b53f75e4ead064d98a018516178eb2fbe0af6bee`) was conducted across four comparative analysis configurations over the registered `cd-eval-v1.1` evaluation corpus (SHA-256: `f97dfa0a66ee65bde5ff9d48786a9374fc9ec811dc3bd3164f91f4b9651e0b36`), governed by metric specification `phase9b-metric-spec-v1.1` (SHA-256: `b015b082560ebabeefe4bb3b60c060813148a0f444f87644a7589bf43dfc6c96`).

### Corpus Composition
- **Total Evaluated Attack Sessions**: 72
- **Synthetic Curated Sessions**: 57 (multi-stage attacks modeling diverse threat profiles)
- **Historical Sanitized Cowrie Sessions**: 15 (real-world attacker captures from honeypot deployments)
- **Strict Intent Denominator**: 71 (one session excluded due to ambiguous ground-truth label)

---

## 2. DISCLOSURE-READY BENCHMARK RESULTS TABLE

| Benchmark Metric / Operational Indicator | RULE_ONLY | LOCAL_ONLY | CLOUD_ONLY | HIERARCHICAL (CloudDecept) | Evidence Classification |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Analysis Mode / Initial Tier** | Forced Baseline (Rule) | Forced Baseline (Local) | Forced Baseline (Cloud) | **Initial HAR: 56 Rule / 15 Local / 1 Cloud** | Implemented & Source-Verified |
| **Cloud-Tier Invocations** | 0 | 0 | 72 | **16** | **Empirically Measured** |
| **Cloud-Tier Invocation Reduction** | Baseline | N/A | Baseline | **77.78% reduction** | **Empirically Measured** |
| **Deterministic Rule Latency (Mean)** | 1.05 ms | N/A | N/A | **1.81 ms** (Rule tier) | **Empirically Measured** |
| **Deterministic Rule Latency (p95 / Max)** | 1.80 ms / 2.50 ms | N/A | N/A | **3.18 ms / 3.83 ms** | **Empirically Measured** |
| **Safe Pipeline Completion Rate** | 72 / 72 (100%) | 72 / 72 (100%) | 72 / 72 (100%) | **72 / 72 (100.0%)** | **Empirically Measured** |
| **Local-Provider Invocations** | 0 | 72 | 0 | **16 attempts** | Implemented & Verified |
| **Local-Provider Timeouts (30.0s)** | 0 | 72 (100%) | 0 | **16 / 16 (100.0%)** | **Negative Finding** |
| **Local Successful Generations** | 0 | 0 (0%) | 0 | **0 / 16 (0.0%)** | **Negative Finding** |
| **Local-Origin Escalations to Cloud** | N/A | 0 | N/A | **15 / 15 (100.0%)** | Implemented & Verified |
| **Cloud Generative Responses** | N/A | 0 | 71 | **16 attempted (9 accepted)** | **Empirically Measured** |
| **Cloud Parse/Schema/Decode Failures** | N/A | 0 | 1 | **0** | **Empirically Measured** |
| **Cloud FOV Outputs Accepted** | N/A | 0 | 30 | **9 outputs** | **Empirically Measured** |
| **Cloud FOV Outputs Rejected** | N/A | 0 | 41 | **7 outputs** (6 local-origin + 1 Story A) | **Empirically Measured** |
| **Terminal Deterministic Rule Fallbacks** | 0 | 72 | 42 (41 FOV rej + 1 schema) | **7 sessions** (6 local-origin + 1 Story A) | Implemented & Verified |
| **Final Execution Tier Distribution** | 72 Rule | 72 Rule (fallback) | 30 Cloud / 42 Rule (fallback) | **63 Rule / 9 Cloud / 0 Local** | Implemented & Verified |
| **Post-Validation Protected Contradictions**| 0 | 0 | 0 | **0 violations** | **Empirically Measured** |
| **Strict Intent Accuracy (Evaluable: 71)** | 0 / 71 (0.0%) | 0 / 71 (0.0%) | 12 / 71 (16.90%) | **3 / 71 (4.23%)** | **Negative Finding** |
| **MITRE Prediction Coverage** | 0 / 72 (0.0%) | 0 / 72 (0.0%) | 30 / 72 (41.67%) | **9 / 72 (12.50%)** | Metric Definition Context |
| **Stability / Reproducibility (48 runs)** | 100% | 100% | N/A | **100% (Fallback state reproducibility)**| Measured Under Fallback |
| **Physical Outbound HTTP Calls** | 0 | 0 | $\approx 144$ (inferred) | **$\approx 32$ (inferred)** | **Inferred — Not Measured** |
| **Monetary Cost Reduction** | N/A | N/A | N/A | **NOT_COMPUTED** | **Not Computed** |
| **Hierarchical Token Usage** | N/A | N/A | N/A | **NOT_REPORTED** | **Not Reported** |

*Note on MITRE Precision: When predicted MITRE set is empty, precision defaults to 1.0 by convention to prevent divide-by-zero errors. High precision without coverage does not indicate substantive predictive capability.*

---

## 3. SEPARATE CONTROLLED DDE EVALUATION

The Deterministic Deception Engine (`dde-v1`) was evaluated independently on the controlled 16-scenario test set (`phase9b_dde_results.jsonl`), testing policy selection and capability allowlist boundaries across diverse behavioral scenarios:
- **Total Controlled Scenarios**: 16
- **Policy Conformance**: **16 / 16 (100.0%)** controlled DDE scenarios produced the expected allowlisted/blocked policy behavior.
- **Scope Note**: This result demonstrates deterministic policy selection and capability gating within contained honeypot boundaries; it was evaluated once on the separate DDE scenario set and does not represent live live-attacker engagement testing.

---

## 4. AUDITED TECHNICAL EFFECT MATRIX

### A. Empirically Measured Under Controlled Conditions
1. **Cloud-Tier Invocation Reduction (77.78%)**: Under the evaluated 72-session `cd-eval-v1.1` corpus and frozen `HAR v1` thresholds, cloud-tier invocations were reduced from 72 in `CLOUD_ONLY` down to 16 in `HIERARCHICAL`.
2. **Low-Latency Deterministic Handling ($\le 3.83$ ms)**: Exactly 56 of 72 sessions (77.78%) were triaged directly to deterministic rule analysis, executing with a mean latency of 1.81 ms and a maximum latency of 3.83 ms.
3. **Safe Pipeline Completion Rate (100.0%)**: All 72 evaluated sessions completed end-to-end processing without unhandled exceptions or service halts, safely resolving through multi-tier failover and deterministic fallback.
4. **FOV Protected-Fact Containment (Zero Leaks)**: Across all evaluated sessions, 0 protected-fact contradictions were permitted into the validated decision state. In the hierarchical arm, FOV successfully caught and rejected 7 contradictory cloud outputs; in the cloud-only arm, FOV caught and rejected 41 contradictory cloud outputs.
5. **DDE Controlled Policy Conformance (100.0%)**: In 16/16 preregistered test scenarios, the Deterministic Deception Engine produced the expected allowlisted/blocked policy behavior.

### B. Inferred — Not Directly Measured
1. **Physical Outbound HTTP Request Reduction ($\approx 77.78\%$)**: Based on the Gemini provider's failover architecture (primary model followed by failover model on HTTP 503), physical outbound requests are estimated at $\approx 144$ for `CLOUD_ONLY` and $\approx 32$ for `HIERARCHICAL`. These requests were **not directly instrumented with network socket packet capture**; therefore, this figure represents an architectural inference rather than a physical measurement.

### C. Proposed Technical Objective / Potential Application (Not Empirically Established)
1. **Attacker Dwell-Time Extension & Live Engagement Optimization**: The DDE closed-loop feedback mechanism is fully architected and passes all policy test suites, but its capacity to prolong dwell time or deceive live human adversaries was evaluated using static recorded traces, not in a live production honeypot deployment. This is classified as **NOT EMPIRICALLY ESTABLISHED**.

### D. Negative Experimental Findings & Limitations
1. **Local Model Inference Timeout (Ollama `qwen2.5:1.5b`)**: Under the tested hardware configuration and 30-second timeout, 100% of local model attempts (16/16 in hierarchical, 72/72 in local-only) timed out when processing multi-kilobyte forensic context envelopes. This result **does NOT support claims of local model speedup or quality parity**; it empirically demonstrates the necessity of CTO's automated escalation and timeout handling.
2. **Local End-to-End Latency Distortion**: In `LOCAL_ONLY`, observed session completion latencies clustered around 30s, 60s, 90s, and 120s due to worker-pool thread queueing behind timed-out requests. These durations reflect queueing effects rather than iterative inference.
3. **Strict Intent Interpretation Accuracy ($\le 16.90\%$)**: Generative model intent predictions frequently deviated from strict taxonomy keys (e.g., generating free-form descriptive prose rather than canonical classification strings), resulting in low strict intent accuracy (16.90% in `CLOUD_ONLY`, 4.23% in `HIERARCHICAL`). This confirms that generative LLM outputs cannot be relied upon as unverified classification sources.

### E. Excluded / Not Supported by Evidence
1. **Monetary Cost Savings**: Monetary cost reduction was **NOT_COMPUTED** because financial pricing models were not configured in the test harness, and token consumption in the hierarchical arm was **NOT_REPORTED**. Claims of monetary cost savings are unsupported by empirical data.
2. **Universal Latency Elimination**: Low latency was measured exclusively for the 56 deterministic rule sessions; overall pipeline latency for complex sessions remains bounded by provider network and inference times.

---

## 5. DETAILED STORY A WORKED EXAMPLE (`story-a-9707d005efc0`)

Story A serves as the canonical edge-case study demonstrating the interaction of BCS, HAR, FOV, and CTO across all trust boundaries.

### Session Characteristics
- **Session ID**: `story-a-9707d005efc0`
- **Total Commands**: 17
- **Raw Command Sequence**:
  1. `whoami`
  2. `id`
  3. `pwd`
  4. `uname -a`
  5. `cat /etc/os-release`
  6. `ls -la`
  7. `find /etc -maxdepth 1 -type f`
  8. `ip addr`
  9. `ip addr`
  10. `ip route`
  11. `ip route`
  12. `cat /etc/hosts`
  13. `cat /etc/passwd`
  14. `cat /etc/group`
  15. `aws sts get-caller-identity`
  16. `aws ec2 describe-instances`
  17. `exit`
- **Authoritative MITRE Techniques**: `T1550.001`, `T1059.009`, `T1087.001`, `T1083`, `T1526`
- **Excluded Commands** (Never executed): `aws s3 ls`, `aws iam list-users`

### Step-by-Step Orchestration Trace
1. **CFE Reconstruction (`cfe-v1.1`)**: Session is reconstructed into canonical evidence. `forensic_evidence_hash` and `analysis_context_hash` are computed.
2. **BCS Scoring (`bcs-v1.1`)**:
   - Scalar score: **7.99** (Total theoretical: 10.0).
   - Complexity Band: **HIGH** ($> 6.0 \text{ to } 8.0$).
   - Verified Threat Severity: **MEDIUM**.
   - *Technical Insight*: Demonstrates that behavioral complexity (diversity of commands and cloud API probing) is strictly orthogonal to threat severity (impact of the intrusion).
3. **HAR Routing (`har-v1`)**:
   - Since $BCS = 7.99 \ge 7.50$, HAR routes initial tier to **`CLOUD_LLM`**.
4. **Cloud Tier Attempt 1 (`gemini-flash-latest`)**:
   - Cloud model processes sanitized AEV prompt and returns analysis envelope.
   - Output asserts that the attacker executed extensive reconnaissance and claims unverified command counts.
5. **FOV Validation (`fov-v1`)**:
   - FOV audits the generated JSON against authoritative CFE evidence.
   - Detects protected-fact contradictions (inconsistent command count and unobserved execution states).
   - Validation Status: **`REJECTED`**.
6. **CTO Multi-Tier Failover (`cto-v1`)**:
   - CTO evaluates rejection: Tier 1 (`CLOUD_LLM`) failed validation.
   - Escalation/de-escalation policy triggers Tier 2 attempt: **`LOCAL_LLM`** (`qwen2.5:1.5b`).
7. **Local Tier Attempt 2 (`ollama`)**:
   - Local model attempts inference on large forensic prompt.
   - Execution hits the 30.0-second safety timeout (`TimeoutError`).
8. **Terminal Fallback**:
   - CTO registers that both allowed generative tiers ($2/2$) have been exhausted without acceptable output (`orchestration_reason: ALL_GENERATIVE_TIERS_EXHAUSTED`).
   - CTO immediately and safely falls back to deterministic rule-based analysis (`status: FALLBACK_RULE_BASED`, `final_tier: RULE_BASED`).
9. **Validated Decision State & DDE**:
   - Deterministic rule analysis produces a clean decision state containing verified MITRE tags and threat scores.
   - DDE receives validated state through the validated decision-state boundary and selects allowlisted capability: `DECOY_CLOUD_RESOURCE` (dry-run execution, zero live system disruption).

---

## 6. THREATS TO VALIDITY & FORMAL LIMITATIONS

1. **Evaluation Corpus Scale**: The evaluation dataset (`cd-eval-v1.1`) contains 72 curated and historical attack sessions. While structurally diverse, larger-scale evaluation across thousands of live concurrent sessions is necessary to measure long-term drift.
2. **Historical Timing Granularity**: In 15 historical Cowrie sessions, flat command logs lacked per-command millisecond timing, although sequence ordering and aggregate duration were strictly preserved.
3. **Local Hardware Constraints**: The local model (`qwen2.5:1.5b`) was evaluated on a shared commodity host environment where CPU-bound quantization caused timeouts on long context windows. Higher-capacity local inference accelerators (e.g., dedicated NPUs/GPUs) are required to evaluate local generation quality.
4. **Provider Transient Instability**: Gemini Flash experienced transient 503 errors and rate-limiting during benchmark bursts, requiring automatic failover to `gemini-flash-lite-latest`.
5. **Taxonomy Alignment Gaps**: The strict intent accuracy metric evaluated exact keyword equivalence against a rigid taxonomy schema, heavily penalizing semantically equivalent descriptive prose produced by generative models.
6. **Provisional Threshold Calibration**: The HAR thresholds (3.50 and 7.50) represent provisional engineering parameters calibrated for the evaluated corpus and should not be construed as universal constants.
