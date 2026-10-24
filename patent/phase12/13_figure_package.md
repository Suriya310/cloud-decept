# Patent Figure Specifications Package
**Document Reference**: `patent/phase12/13_figure_package.md`
**Phase Baseline**: Phase 12 — Professional-Review Handoff
**Date**: October 19, 2026
**Audience**: Qualified Patent Attorney / Patent Draftsman
**Status**: COMPLETE TECHNICAL FIGURE DESCRIPTIONS & FLOWCHARTS (FIG. 1 – FIG. 13)

---

## FIG. 1 — Overall System Architecture

```mermaid
graph TD
    subgraph SENSOR_BOUNDARY ["Untrusted Honeypot Sensor Boundary"]
        A["102: Attacker"] -->|TCP/SSH Session| B["104: Containerized Honeypot (Cowrie)"]
        B -->|Raw Event Logs| C["106: Authoritative Telemetry Store (ClickHouse)"]
    end

    subgraph INGESTION_AND_EVIDENCE ["Deterministic Evidence Subsystem"]
        C -->|Session Records| D["108: Canonical Evidence Synthesizer (cfe-v1.1)"]
        D -->|Fact Partition| E["110: Canonical Forensic Evidence (CFE)"]
        D -->|Context Partition| F["112: Canonical Analysis Context (ACX)"]
        E -->|Canonical Facts| G["114: Evidence Hash SHA-256 Engine"]
        F -->|Prompt/Model Specs| H["116: Context Hash SHA-256 Engine"]
    end

    subgraph PRE_GENERATIVE_ROUTING ["Resource-Aware Pre-Generative Routing Subsystem"]
        E -->|Interaction Metrics| I["118: Behavioral Complexity Engine (bcs-v1.1)"]
        I -->|Complexity Metric [0.0 - 10.0]| J["120: Hierarchical Analysis Router (har-v1)"]
    end

    subgraph ANALYSIS_TIERS ["Heterogeneous Analysis Tiers"]
        J -->|BCS < 3.50 (Low)| K["122: Deterministic Rule Analysis Engine"]
        J -->|3.50 <= BCS < 7.50 (Mod)| L["124: Local SLM Tier (Ollama)"]
        J -->|BCS >= 7.50 (High)| M["126: External LLM Tier (Gemini API)"]
    end

    subgraph ORCHESTRATION_AND_VALIDATION ["Orchestration & Validation Subsystem"]
        L & M -->|Raw Generation| N["128: Forensic Output Validator (fov-v1)"]
        E -->|Protected Facts| N
        N -->|Contradiction / Error| O["130: Cross-Tier Orchestrator (cto-v1)"]
        O -->|Acyclic Fallback| L & K
        N -->|Validated State Object| P["132: Validated Decision State Contract"]
    end

    subgraph ADAPTIVE_DECEPTION ["Deterministic Deception Subsystem"]
        P -->|Validated State| Q["134: Deception Decision Engine (dde-v1)"]
        Q -->|Select Capability| R["136: Allowlisted Deception Capability Registry"]
        R -->|Staleness Revalidation| S["138: Pre-Execution Hash Verifier"]
        S -->|Safe Adapter Invocation| T["140: Decoy Environment Controller"]
        T -->|Synthetic Marker Injection| B
    end
```

### Component Reference & Structural Taxonomy
- **Numbered Elements**:
  - `102`: External Adversary (untrusted actor)
  - `104`: Containerized Honeypot (Cowrie SSH daemon inside Docker isolation)
  - `106`: Authoritative Telemetry Datastore (append-only ClickHouse instance)
  - `108`: Canonical Evidence Synthesizer (`cfe-v1.1`)
  - `110`: Canonical Forensic Evidence Record (`CFE`)
  - `112`: Canonical Analysis Context Record (`ACX`)
  - `114`: Evidence Hash SHA-256 Engine
  - `116`: Context Hash SHA-256 Engine
  - `118`: Behavioral Complexity Scoring Engine (`bcs-v1.1`)
  - `120`: Hierarchical Analysis Router (`har-v1`)
  - `122`: Deterministic Rule Analysis Engine (Deterministic Rule Pre-Routing Without Generative-Model Invocation)
  - `124`: Local Small Language Model Tier (`Ollama` running `qwen2.5:1.5b`)
  - `126`: External High-Capability Large Language Model Tier (`Gemini 2.5 Flash`)
  - `128`: Deterministic Forensic Output Validator (`fov-v1`)
  - `130`: Acyclic Cross-Tier Orchestration State Machine (`cto-v1`)
  - `132`: Validated Decision-State Barrier Contract (`ValidatedDecisionState`)
  - `134`: Deterministic Deception Decision Engine (`dde-v1`)
  - `136`: Allowlisted Capability Registry (`DECEPTION_CAPABILITY_REGISTRY`)
  - `138`: Pre-Execution Hash Revalidation Gate
  - `140`: Contained Decoy Environment Execution Controller
- **Trust Boundaries**:
  - *Boundary A (Untrusted Sensor Boundary)*: Encompasses `102` and `104`. Raw events are logged immutably to `106`.
  - *Boundary B (Generative Invalidation Boundary)*: Generative tiers `124` and `126` operate outside the trusted kernel. Generative output is strictly untrusted until validated by `128`.
  - *Boundary C (Validated Decision-State Boundary)*: `132` strictly blocks ungrounded prose, prompts, and raw generative strings from entering `134`.
- **Deterministic vs. Generative Components**:
  - Deterministic: `108`, `114`, `116`, `118`, `120`, `122`, `128`, `130`, `134`, `136`, `138`, `140`.
  - Generative (Probabilistic): `124`, `126`.
- **Authoritative Evidence**: Records originating in `106` and synthesized into `110`. The evaluated DDE adapters do not mutate authoritative ClickHouse logs.

---

## FIG. 2 — Telemetry Ingestion to Canonical Evidence Construction

```mermaid
flowchart TD
    A["202: Raw Cowrie Event Stream (JSON)"] --> B["204: Telemetry Parsing & Session Grouping"]
    B --> C["206: Chronological Command Event Ordering"]
    B --> D["208: Authentication Outcome Extraction (Auth Accepted/Rejected)"]
    B --> E["210: Shell Grant Detection (PTY Allocated)"]
    B --> F["212: Network Socket Metadata (IP, Port, Duration)"]

    C & D & E & F --> G["214: Canonical Evidence Assembler (cfe-v1.1)"]
    G --> H["216: CanonicalForensicEvidence Object"]
    H --> I["218: Stable Canonical Serialization (Sorted Keys, UTF-8)"]
    I --> J["220: SHA-256 Digest Engine"]
    J --> K["222: forensic_evidence_hash"]
```

### Component Reference
- `202`: Raw asynchronous event stream from honeypot sensor
- `204`: Stream parser filtering by session UUID
- `206`: Sequence normalizer enforcing strict monotonically increasing timestamps
- `208`: Deterministic parser for authentication events
- `210`: Terminal shell detection module
- `212`: Network socket metadata extractor
- `214`: Canonical evidence assembler
- `216`: Authoritative `CanonicalForensicEvidence` dataclass
- `218`: Deterministic JSON serializer (enforces deterministic key ordering)
- `220`: Cryptographic SHA-256 hashing engine
- `222`: Resulting 64-character hexadecimal `forensic_evidence_hash`

---

## FIG. 3 — Evidence Identity vs. Analysis-Context Identity Partitioning

```mermaid
flowchart LR
    subgraph FACT_DOMAIN ["Authoritative Fact Domain (CFE)"]
        A["302: Session Observation Events"] --> B["304: Canonical Forensic Evidence (CFE)"]
        B --> C["306: SHA-256 Evidence Digest (forensic_evidence_hash)"]
    end

    subgraph EPHEMERAL_DOMAIN ["Analysis Context Domain (Ephemeral)"]
        D["308: Model ID & Version"] --> E["314: Canonical Analysis Context (ACX)"]
        F["310: System Prompt Template"] --> E
        G["312: Routing & Fallback Policies"] --> E
        E --> H["316: SHA-256 Context Digest (analysis_context_hash)"]
    end

    subgraph STALENESS_MONITOR ["Decoupled Staleness Monitor"]
        C & H --> I["318: check_staleness(CFE, ACX)"]
        I -->|CFE Mutated?| J["320: EVIDENCE_STALE Condition"]
        I -->|ACX Mutated?| K["322: CONTEXT_STALE Condition"]
        I -->|Both Match?| L["324: CURRENT State Confirmed"]
    end
```

### Description
FIG. 3 illustrates the architectural decoupling between authoritative observation facts (`304`) and mutable analysis context parameters (`314`). Independent tracking enables distinct error classifications: `EVIDENCE_STALE` (`320`) triggers when live attacker interaction occurs mid-inference; `CONTEXT_STALE` (`322`) triggers when prompts or policies are modified during runtime.

---

## FIG. 4 — Behavioral Complexity Scoring (BCS v1.1) Flow

```mermaid
flowchart TD
    A["402: Canonical Forensic Evidence Record"] --> B["404: Extract Command Strings Array"]

    B --> C["406: Factor 1: Command Count (0 to 2.50 pts)"]
    B --> D["408: Factor 2: Syntax Diversity (0 to 2.50 pts)"]
    B --> E["410: Factor 3: Interaction Rate / Inter-Arrival (0 to 2.50 pts)"]
    B --> F["412: Factor 4: Recon Keywords (Cloud/Creds) (0 to 2.50 pts)"]

    C & D & E & F --> G["414: Deterministic Weighted Summation"]
    G --> H["416: BCS Score Normalizer (Range: 0.00 to 10.00)"]

    H --> I{"418: Complexity Band Classifier"}
    I -->|BCS < 3.50| J["420: LOW Complexity"]
    I -->|3.50 <= BCS < 5.50| K["422: MODERATE Complexity"]
    I -->|5.50 <= BCS < 7.50| L["424: HIGH Complexity"]
    I -->|BCS >= 7.50| M["426: VERY HIGH Complexity"]

    subgraph ORTHOGONALITY_ASSERTION ["Orthogonality Principle"]
        N["428: Verified Threat Severity (LOW / MED / HIGH / CRIT)"] -.->|Independent Axis| I
    end
```

---

## FIG. 5 — Hierarchical Analysis Router (HAR v1) Tier Selection

```mermaid
flowchart TD
    A["502: Input: BCS Score & Verified Severity"] --> B{"504: BCS < 3.50?"}

    B -->|YES| C["506: Select RULE_BASED Tier (har_initial_tier)"]
    C --> D["508: Dispatch to Deterministic Rule Engine (0ms LLM Overhead)"]

    B -->|NO| E{"510: 3.50 <= BCS < 7.50?"}
    E -->|YES| F["512: Select LOCAL_LLM Tier (har_initial_tier)"]
    F --> G["514: Dispatch to Local Small Language Model (Ollama)"]

    E -->|NO (BCS >= 7.50)| H["516: Select CLOUD_LLM Tier (har_initial_tier)"]
    H --> I["518: Dispatch to External Large Language Model (Gemini API)"]
```

---

## FIG. 6 — Model-Safe Evidence View Projection & Secret Shielding

```mermaid
flowchart LR
    A["602: Canonical Forensic Evidence"] --> B["604: Secret Shielding Scanner (Regex Engine)"]
    B -->|Private Key PEM / Bearer Tokens?| C{"606: Critical Secret Detected?"}
    C -->|YES| D["608: Hard Block: Abort API Dispatch; Fallback to Rule Tier"]
    C -->|NO| E["610: Credential Redaction Filter"]
    E -->|Replace Sensitive Passwords with Synthetic Tokens| F["612: Model-Safe Evidence View (AEV)"]
    F --> G["614: JSON Serializer for Generative Prompt Injection"]
```

---

## FIG. 7 — Forensic Output Validator (FOV v1) Protected-Fact Validation

```mermaid
flowchart TD
    A["702: Raw Generative JSON Output"] --> B["704: Schema Parser & Claim Disaggregator"]
    B --> C["706: Discrete OBSERVATION Claims"]
    B --> D["708: Discrete INFERENCE Claims"]

    subgraph PROTECTED_FACT_ENGINE ["Authoritative Ground Truth"]
        E["710: Protected Facts Allowlist (Auth, Shell, Exact Cmds)"]
    end

    C --> F{"712: Observation Matches Protected Fact Exactly?"}
    F -->|NO: Fact Contradicted| G["714: Auto-Correct Fact or Quarantine Claim"]
    F -->|YES| H["716: Observation Validated"]

    D --> I{"718: Inference Supported by Validated Observation?"}
    I -->|NO: Ungrounded Speculation| J["720: Quarantine Claim; Strip from State"]
    I -->|YES| K["722: Inference Validated"]

    G & J --> L{"724: Contradiction Count > Threshold or Invariant Violated?"}
    L -->|YES| M["726: Emit Whole-Analysis REJECTED Status ──► Trigger CTO Fallback"]
    L -->|NO| N["728: Emit ValidatedDecisionState with Sanitized Claims"]
```

---

## FIG. 8 — Cross-Tier Orchestrator (CTO v1) Bounded Acyclic State Machine

```mermaid
stateDiagram-v2
    [*] --> TIER_SELECTED: har_initial_tier

    TIER_SELECTED --> RULE_BASED: BCS < 3.50
    TIER_SELECTED --> LOCAL_LLM: 3.50 <= BCS < 7.50
    TIER_SELECTED --> CLOUD_LLM: BCS >= 7.50

    RULE_BASED --> SUCCESS: Deterministic Analysis Validated

    LOCAL_LLM --> SUCCESS: Local Gen Validated by FOV
    LOCAL_LLM --> CLOUD_LLM: Connection Error / Timeout / FOV Reject (Attempt 1)

    CLOUD_LLM --> SUCCESS: Cloud Gen Validated by FOV
    CLOUD_LLM --> LOCAL_LLM: API Rate Limit (429) / Timeout (Attempt 1)

    LOCAL_LLM --> RULE_FALLBACK: Second Gen Attempt Fails (Attempts Exhausted)
    CLOUD_LLM --> RULE_FALLBACK: Second Gen Attempt Fails (Attempts Exhausted)

    RULE_FALLBACK --> SUCCESS: Terminal Rule Execution Complete
    SUCCESS --> [*]
```

### Description
FIG. 8 illustrates the strictly bounded acyclic state transitions enforced by `cto-v1`. Maximum generative attempts are constrained to $\le 2$. Infinite loops are mathematically impossible because transitions flow unidirectionally toward `RULE_FALLBACK`.

---

## FIG. 9 — Validated Decision-State Contract Barrier

```mermaid
flowchart TD
    subgraph UNTRUSTED_ZONE ["Untrusted / Generative Prose Zone"]
        A["902: Unvalidated Natural Language LLM Responses"]
        B["904: Hallucinated / Quarantined Security Claims"]
        C["906: Prompt Injection Artifacts / Exploit Payloads"]
    end

    A & B & C -->|BLOCKED BY CONTRACT| D["908: Validated Decision State Barrier"]

    subgraph TRUSTED_KERNEL ["Trusted Deterministic Kernel (ValidatedDecisionState)"]
        D --> E["910: forensic_evidence_hash (SHA-256)"]
        D --> F["912: analysis_context_hash (SHA-256)"]
        D --> G["914: verified_severity & threat_score"]
        D --> H["916: validated_mitre_techniques (Verified Strings Array)"]
        D --> I["918: safe_supported_inferences (Sanitized Inferences Array)"]
        D --> J["920: validated_commands (Exact Canonical Strings)"]
    end

    E & F & G & H & I & J --> K["922: Deterministic Deception Controller (dde-v1)"]
```

---

## FIG. 10 — Allowlisted Deception Capability Registry & Decision Logic

```mermaid
flowchart TD
    A["1002: Ingest ValidatedDecisionState"] --> B{"1004: is_stale == TRUE or fov_status == REJECTED?"}
    B -->|YES| C["1006: Select PASSIVE_TELEMETRY (Maintain Baseline Containment)"]

    B -->|NO| D{"1008: Validated Cloud Recon (T1526, T1059.009, aws cmds)?"}
    D -->|YES| E["1010: Select DECOY_CLOUD_RESOURCE (Deploy Mock AWS EC2 Profile)"]

    D -->|NO| F{"1012: Validated Cred Hunting (T1552, shadow, id_rsa)?"}
    F -->|YES| G["1014: Select SYNTHETIC_CREDENTIAL_DECOY (Deploy Mock Honeytokens)"]

    F -->|NO| H{"1016: Systematic Host Recon (cmds > 4 or BCS >= 3.50)?"}
    H -->|YES| I["1018: Select HOST_EMULATION (Maintain Synthetic Host Baseline)"]

    H -->|NO| J["1020: Select PASSIVE_TELEMETRY (Passive Monitoring)"]

    E & G & I & J --> K["1022: Capability Allowlist Gate (Reject if Not Registered)"]
    K --> L["1024: Pre-Execution Hash Revalidation (curr_f_hash == dec_f_hash)"]
    L -->|Mismatch| M["1026: Abort Execution (EVIDENCE_STALE / CONTEXT_STALE)"]
    L -->|Match| N["1028: Idempotency & Cooldown Verification"]
    N --> O["1030: Execute Non-Mutating Decoy Adapter"]
```

---

## FIG. 11 — Complete Closed-Loop Causality & Fresh Telemetry Cycle

```mermaid
flowchart TD
    A["1102: Adversary Interacts with Decoy"] --> B["1104: Telemetry Logged to ClickHouse"]
    B --> C["1106: cfe-v1.1 Synthesizes Canonical Evidence"]
    C --> D["1108: bcs-v1.1 Calculates Behavioral Complexity"]
    D --> E["1110: har-v1 Routes to Selected Analysis Tier"]
    E --> F["1112: cto-v1 Manages Bounded Fallback"]
    F --> G["1114: fov-v1 Validates Model Inferences Against Facts"]
    G --> H["1116: dde-v1 Formulates Allowlisted Deception Adaptation"]
    H --> I["1118: Decoy Container Reconfigured (Synthetic File/Role)"]
    I -->|Adversary Discovers Synthetic Resource| J["1120: Adversary Issues New Probe / Interaction"]
    J -->|Produces New Interactive Events| B
```

---

## FIG. 12 — Story A Worked Execution Trace (Session `9707d005efc0`)

```mermaid
sequenceDiagram
    autonumber
    actor Attacker
    participant Honeypot as 104: Honeypot Decoy
    participant Ingestion as 108: CFE / BCS Engine
    participant Router as 120: HAR Router
    participant CloudLLM as 126: Cloud LLM Tier (Gemini)
    participant FOV as 128: FOV Validator
    participant CTO as 130: CTO Orchestrator
    participant LocalLLM as 124: Local SLM Tier (Ollama)
    participant RuleEngine as 122: Rule Analysis Engine
    participant DDE as 134: DDE Controller

    Attacker->>Honeypot: 17 Commands (whoami ... aws sts ... aws ec2 ... exit)
    Honeypot->>Ingestion: Ingests 17 Commands & Auth Records
    Ingestion->>Ingestion: Computes BCS = 7.99 (HIGH Complexity, MEDIUM Severity)
    Ingestion->>Router: BCS 7.99 >= 7.50
    Router->>CloudLLM: Dispatches to CLOUD_LLM (Gemini 2.5 Flash)
    CloudLLM-->>FOV: Returns Generative Analysis (Contradicts Protected Facts)
    FOV-->>CTO: Rejects Analysis (fov_validation_status: REJECTED)
    CTO->>LocalLLM: Acyclic Fallback: Dispatches to LOCAL_LLM (Ollama)
    LocalLLM-->>CTO: 30.0s Execution Bound Exceeded (TimeoutError)
    CTO->>RuleEngine: Exhausted Generative Tiers: Terminal Fallback to RULE_BASED
    RuleEngine-->>FOV: Deterministic Output (Validated T1550.001, T1059.009, T1087.001, T1083, T1526)
    FOV->>DDE: Emits ValidatedDecisionState (Cloud Recon Validated)
    DDE->>Honeypot: Executes DECOY_CLOUD_RESOURCE (Simulated Adapter; Non-Mutating)
```

---

## FIG. 13 — Experimental Resource Reduction: 72 vs. 16 Invocations

```mermaid
xychart-beta
    title "Cloud-Tier Generative Invocations: Baseline vs. Hierarchical (N=72 Sessions)"
    x-axis ["Cloud-Only Baseline", "Hierarchical CloudDecept"]
    y-axis "Total Cloud API Calls" 0 --> 80
    bar [72, 16]
```

### Empirical Summary
- **Baseline Invocations**: 72 Cloud LLM calls (72/72 sessions invoked remote API in CLOUD_ONLY mode).
- **Hierarchical Invocations**: 16 Cloud LLM calls (1 initial routing + 15 escalations from local timeouts).
- **Net Reduction**: **77.78% reduction in cloud generative model calls** across the frozen evaluated corpus, with 56 sessions processed with low-latency deterministic handling in $\le 3.83\text{ ms}$ (mean $1.81\text{ ms}$, median $1.85\text{ ms}$) via deterministic rule pre-routing without generative-model invocation.
