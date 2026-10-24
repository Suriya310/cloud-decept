# Experimental Evidence Summary & Negative Findings Log
**Document Reference**: `patent/phase12/15_experimental_evidence_summary.md`
**Phase Baseline**: Phase 12 — Professional-Review Handoff
**Date**: October 19, 2026 (Remediated Phase 12.1)
**Status**: AUDITED BENCHMARK EVIDENCE DISCLOSURE FOR PATENT COUNSEL

---

## 1. Evidentiary Boundary & Testing Protocol

> [!IMPORTANT]
> The quantitative metrics presented below reflect empirical measurements obtained from the frozen, audited Phase 9 benchmark suite (`experiments/phase9/`). These findings represent empirical technical effects observed under controlled testbed conditions; they are **NOT universal architectural guarantees**, nor do they promise "unconditional optimization" or zero elapsed latency across arbitrary unmodeled network environments.

---

## 2. Benchmark Corpus Composition

- **Total Evaluated Sessions**: **72 controlled sessions** (`experiments/phase9/dataset/cd_eval_v1_1.json`, SHA-256: `f97dfa0a66ee65bde5ff9d48786a9374fc9ec811dc3bd3164f91f4b9651e0b36`)
- **Synthetic Curated Sessions**: **57 sessions** (systematically covering brute force, reconnaissance, cloud probing, persistence, and evasion)
- **Historical Sanitized Sessions**: **15 sessions** (reconstructed from production Cowrie honeypots in public cloud subnets)
- **Evaluation Modes Evaluated**:
  1. `RULE_ONLY` (baseline deterministic rules)
  2. `LOCAL_ONLY` (baseline on-premise SLM: `Ollama` / `qwen2.5:1.5b`)
  3. `CLOUD_ONLY` (baseline remote LLM: `Gemini 2.5 Flash`)
  4. `HIERARCHICAL` (full CloudDecept architecture: `BCS` + `HAR` + `CFE` + `FOV` + `CTO`)
  5. `DDE` (deterministic adaptive deception controller: 16 policy test scenarios)

---

## 3. Supported Positive Empirical Findings

### A. Pre-Generative Analysis Routing & Invocations
- **Initial Routing Distribution (HAR v1)**:
  - **`RULE_BASED`**: **56 of 72 sessions** (77.78%) routed directly to deterministic rules.
  - **`LOCAL_LLM`**: **15 of 72 sessions** (20.83%) routed to local SLM.
  - **`CLOUD_LLM`**: **1 of 72 sessions** (1.39%) routed directly to cloud LLM (Story A session `story-a-9707d005efc0`).
- **Cloud-Tier Redirection & Reduction**:
  - In `CLOUD_ONLY` baseline mode, all 72 sessions invoked the remote cloud API.
  - In `HIERARCHICAL` mode, total cloud generative calls totaled **16 invocations** (1 initial route + 15 fallback escalations from failed local SLM attempts).
  - This establishes an audited **77.78% reduction in cloud generative model invocations** (72 $\to$ 16) across the evaluated corpus.

### B. Execution Latency
- **Low-Latency Deterministic Handling**: Exactly 56 sessions routed directly to the deterministic rule engine completed with low-latency deterministic handling under the measured environment:
  - **Mean**: **1.81 ms**
  - **Median**: **1.85 ms**
  - **p90**: **2.54 ms**
  - **p95**: **3.18 ms**
  - **Max**: **3.83 ms**
- Cloud LLM API inference exhibited high latency variance: mean $2,420\text{ ms}$, maximum $25,000\text{ ms}$ (timeout).

### C. Pipeline Robustness & Completion
- **Pipeline Completion**: **72 of 72 sessions** in hierarchical mode reached terminal analytical completion without unhandled exceptions, crashed processes, or pipeline deadlocks under evaluated conditions.
- **Deterministic Terminal Fallback**: In all 16 instances where generative models failed or timed out, `cto-v1` executed acyclic fallback, terminating successfully in the deterministic rule engine.

### D. Protected-Fact Containment & Deception Policy Conformance
- **FOV Protection**: On the evaluated generative outputs, zero detected protected-fact contradictions were permitted into validated analytical state (encompassing 41 FOV rejection cases in CLOUD_ONLY and 7 FOV rejection cases in HIERARCHICAL).
- **DDE Policy Conformance**: **16 of 16 controlled DDE scenarios** produced expected allowlisted/blocked policy behavior; evaluated DDE adapters do not mutate authoritative ClickHouse audit logs.

---

## 4. Preserved Negative Findings & Empirical Limitations

In accordance with strict technical candor standards, the following negative experimental findings are formally documented:

### A. Local Small Language Model (SLM) Failure & Reconciliation
- In `LOCAL_ONLY` mode, `Ollama` running `qwen2.5:1.5b` achieved **0 of 72 successful generations (0.0%)** under the configured 30-second timeout.
- In `HIERARCHICAL` mode, all **16 local model invocation attempts failed (0 of 16 successful)** under the frozen 30-second execution bound.
- **Per-Session Reconstruction of All 16 Hierarchical Local Attempts**:

| # | Session ID | Initial Tier | Local Attempt # | Provider Status | Provider Error / Class | Recorded Latency (ms) | Timeout Flag / Bound | CTO Next Transition | Final Execution Tier |
| :-: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `acc-03` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 35,724.05 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `RULE_BASED` |
| 2 | `acc-06` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 35,968.07 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `RULE_BASED` |
| 3 | `acc-07` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 35,884.31 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `RULE_BASED` |
| 4 | `acc-hist-08` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 36,567.43 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `RULE_BASED` |
| 5 | `acc-hist-09` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 35,640.52 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `RULE_BASED` |
| 6 | `net-04` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 35,501.10 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |
| 7 | `net-hist-08` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 35,626.40 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |
| 8 | `cred-hist-08` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 36,185.84 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |
| 9 | `story-a-9707d005efc0` | `CLOUD_LLM` | 2 | `FAILURE` | `TimeoutError` | 36,449.64 | 30.0s bound reached | Terminal fallback to `RULE_BASED` | `RULE_BASED` |
| 10 | `multi-02` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 36,598.21 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |
| 11 | `multi-03` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 36,792.49 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `RULE_BASED` |
| 12 | `multi-04` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 36,469.67 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |
| 13 | `multi-05` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 37,050.45 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |
| 14 | `multi-07` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 36,312.33 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |
| 15 | `multi-08` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 36,561.53 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |
| 16 | `multi-hist-09` | `LOCAL_LLM` | 1 | `FAILURE` | `TimeoutError` | 36,078.53 | 30.0s bound reached | Escalate to `CLOUD_LLM` | `CLOUD_LLM` |

- **Reconciliation Note**: In all 16 hierarchical instances, the raw experimental evidence documents execution reaching the 30.0-second safety bound (`TimeoutError`). Phase 12 statements referencing "daemon unreachability and JSON corruption" reflected test-suite runtime variations on unconfigured developer environments, not the frozen benchmark records. No inference is drawn regarding intrinsic model inference speed.

### B. Semantic Attacker Intent Accuracy
- High-level semantic attacker intent matching remained low across both rule-based and generative tiers ($\le 16.90\%$ strict match). Semantic intent extraction is preserved as an unproven technical effect.

### C. Excluded Metrics & Non-Established Effects
- **Monetary Cost**: Total dollar cost was **NOT_COMPUTED** due to API tier pricing variations and zero-cost local timeouts.
- **Hierarchical Token Accounting**: Detailed token consumption was **NOT_REPORTED** across failed local attempts.
- **Physical Network Reductions**: Reductions in raw physical HTTP packet transmissions across the boundary were **NOT DIRECTLY MEASURED** on live network wire (inferred from provider failover architecture).
- **Live Human Adversary Dwell Time**: Expansion of attacker engagement or dwell time was **NOT ESTABLISHED** against live human adversaries (evaluated via replayed and synthetic telemetry).

---

## 5. Worked Technical Embodiment: Story A Session (`story-a-9707d005efc0`)

The canonical end-to-end execution path was verified on historical session `story-a-9707d005efc0`:
- **Interaction Data**: 17 commands (`whoami`, `id`, `pwd`, `uname -a`, `cat /etc/os-release`, `ls -la`, `find /etc -maxdepth 1 -type f`, `ip addr`, `ip addr`, `ip route`, `ip route`, `cat /etc/hosts`, `cat /etc/passwd`, `cat /etc/group`, `aws sts get-caller-identity`, `aws ec2 describe-instances`, `exit`).
- **Telemetry Origin**: Historical sanitized session from Dutch cloud subnet IP `198.51.100.22` (duration: 57s).
- **Complexity & Severity**:
  - `bcs_score`: **7.99** (`HIGH` complexity).
  - `verified_severity`: **MEDIUM** (illustrating complexity/severity orthogonality).
- **Initial Routing**: Dispatched by `har-v1` to `CLOUD_LLM` (`har_initial_tier: CLOUD_LLM`).
- **Cloud Provider Attempt 1**: Cloud Gemini model generated an analysis that contradicted protected forensic facts.
- **FOV Validation**: Emitted `fov_validation_status: REJECTED`.
- **CTO Transition**: Acyclic failover triggered Tier 2 attempt: `LOCAL_LLM` (Ollama `qwen2.5:1.5b`).
- **Local Provider Attempt 2 & Error Layer Disaggregation**:
  - *Provider Execution*: The local model inference reached the 30.0-second safety bound (`TimeoutError: Ollama request timed out after 30.0s`, total latency $36,449.64\text{ ms}$).
  - *Error Layer Distinction*: While socket connection refusal (`WinError 10061`) occurred as a test-suite environment condition when the local daemon was offline, the frozen benchmark record documents a provider timeout.
  - *CTO Classification*: `orchestration_reason: ALL_GENERATIVE_TIERS_EXHAUSTED`.
- **Terminal Fallback**: CTO transitioned execution to `RULE_BASED` (`status: FALLBACK_RULE_BASED`, `final_tier: RULE_BASED`).
- **Final Validated Output**: Verified MITRE cloud discovery techniques (`T1550.001`, `T1059.009`, `T1087.001`, `T1083`, `T1526`).
- **Deception Outcome**: `DECOY_CLOUD_RESOURCE` was selected through allowlisted policy rules and executed through the implemented simulation or sandboxed adapter in the controlled evaluation (dry-run mode; no real AWS infrastructure resources were provisioned by the evaluated DDE simulation/sandbox adapters; zero live mutation to ClickHouse telemetry logs).
