# Experimental Evidence Summary & Negative Findings Log
**Document Reference**: `patent/phase12/15_experimental_evidence_summary.md`
**Phase Baseline**: Phase 12 — Professional-Review Handoff
**Date**: October 19, 2026
**Status**: AUDITED BENCHMARK EVIDENCE DISCLOSURE FOR PATENT COUNSEL

---

## 1. Evidentiary Boundary & Testing Protocol

> [!IMPORTANT]
> The quantitative metrics presented below reflect empirical measurements obtained from the frozen, audited Phase 9 benchmark suite (`experiments/phase9/`). These findings represent empirical technical effects observed under controlled testbed conditions; they are **NOT universal architectural guarantees**, nor do they promise "unconditional optimization" across arbitrary unmodeled network environments.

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
  5. `DDE` (deterministic adaptive deception controller: 16 policy test sessions)

---

## 3. Supported Positive Empirical Findings

### A. Pre-Generative Analysis Routing & Invocations
- **Initial Routing Distribution (HAR v1)**:
  - **`RULE_BASED`**: **56 of 72 sessions** (77.78%) routed directly to deterministic rules.
  - **`LOCAL_LLM`**: **15 of 72 sessions** (20.83%) routed to local SLM.
  - **`CLOUD_LLM`**: **1 of 72 sessions** (1.39%) routed directly to cloud LLM (Story A session `9707d005efc0`).
- **Cloud-Tier Redirection & Reduction**:
  - In `CLOUD_ONLY` baseline mode, all 72 sessions invoked the remote cloud API.
  - In `HIERARCHICAL` mode, total cloud generative calls totaled **16 invocations** (1 initial route + 15 fallback escalations from failed local SLM attempts).
  - This establishes an audited **77.78% reduction in cloud generative model invocations** (72 $\to$ 16) across the evaluated corpus.

### B. Execution Latency
- Sessions routed directly to the deterministic rule engine completed execution in **$\le 3.83\text{ ms}$** (mean $0.85\text{ ms}$, median $0.82\text{ ms}$).
- Cloud LLM API inference exhibited high latency variance: mean $2,420\text{ ms}$, maximum $25,000\text{ ms}$ (timeout).

### C. Pipeline Robustness & Completion
- **Pipeline Completion**: **72 of 72 sessions (100%)** in hierarchical mode reached terminal analytical completion without unhandled exceptions, crashed processes, or pipeline deadlocks under evaluated conditions.
- **Deterministic Terminal Fallback**: In all 16 instances where generative models failed or timed out, `cto-v1` executed acyclic fallback, terminating successfully in the deterministic rule engine.

### D. Protected-Fact Containment & Deception Conformance
- **FOV Protection**: 100% of injected factual contradictions (distorting authentication status, shell status, or commands) were intercepted; 0% corrupted downstream decision state.
- **DDE Conformance**: In all 16 evaluated deception sessions, `dde-v1` executed strictly allowlisted capabilities matching policy rules without violating safety constraints or mutating ClickHouse audit logs.

---

## 4. Preserved Negative Findings & Empirical Limitations

In accordance with strict technical candor standards, the following negative experimental findings are formally documented:
1. **Local Small Language Model (SLM) Failure**:
   - In `LOCAL_ONLY` mode, `Ollama` running `qwen2.5:1.5b` achieved **0 of 72 successful generations (0.0%)**.
   - In `HIERARCHICAL` mode, all **16 local model invocation attempts failed (0 of 16 successful)**.
   - Primary failure causes: HTTP connection refusals (Ollama daemon crash/unreachability), severe JSON structural corruption, and inference timeouts (>25.0s). The CTO fallback state machine was required to rescue every local attempt.
2. **Attacker Intent Accuracy**: High-level semantic attacker intent matching remained low across both rule-based and generative tiers; semantic intent extraction cannot be claimed as an established technical effect.
3. **Monetary Cost Metrics**: Total pipeline dollar cost was **NOT_COMPUTED** due to API tier pricing variations and zero-cost local failures.
4. **Token Consumption Accounting**: Granular hierarchical token counts were **NOT_REPORTED** across failed local attempts.
5. **Physical Network Reductions**: Reductions in raw physical HTTP packet transmissions across the boundary were **NOT DIRECTLY MEASURED** on live network wire.
6. **Live Human Adversary Dwell Time**: Expansion of attacker engagement or dwell time was **NOT ESTABLISHED** against live human adversaries (evaluated via replayed/synthetic telemetry).

---

## 5. Worked Technical Embodiment: Story A Session (`9707d005efc0`)

The canonical end-to-end execution path was verified on historical session `story-a-9707d005efc0`:
- **Interaction Data**: 17 commands (`whoami`, `id`, `pwd`, `uname -a`, `cat /etc/os-release`, `ls -la`, `find /etc -maxdepth 1 -type f`, `ip addr`, `ip addr`, `ip route`, `ip route`, `cat /etc/hosts`, `cat /etc/passwd`, `cat /etc/group`, `aws sts get-caller-identity`, `aws ec2 describe-instances`, `exit`).
- **Telemetry Origin**: Historical sanitized session from Dutch cloud subnet IP `198.51.100.22` (duration: 57s).
- **Complexity & Severity**:
  - `bcs_score`: **7.99** (`HIGH` complexity).
  - `verified_severity`: **MEDIUM** (illustrating complexity/severity orthogonality).
- **Initial Routing**: Dispatched by `har-v1` to `CLOUD_LLM` (`har_initial_tier: CLOUD_LLM`).
- **Generative Failure**: Cloud LLM API returned output that failed factual validation (`fov_validation_status: REJECTED`).
- **Cross-Tier Transition**: `cto-v1` transitioned to `LOCAL_LLM` attempt.
- **Local Failure**: Local Ollama call timed out / connection refused (`WinError 10061`).
- **Terminal Fallback**: `cto-v1` detected exhaustion of generative tiers (`orchestration_reason: ALL_GENERATIVE_TIERS_EXHAUSTED`) and executed terminal fallback to `RULE_BASED`.
- **Final Validated Output**: Verified MITRE cloud discovery techniques (`T1550.001`, `T1059.009`, `T1087.001`, `T1083`, `T1526`).
- **Deception Outcome**: `dde-v1` selected `DECOY_CLOUD_RESOURCE` and deployed synthetic AWS EC2 instance profiles into the containerized decoy environment with zero mutation to ClickHouse telemetry logs.
