# Omitted Earlier Patent References & Cisco Continuity Verification
**Document Reference**: `patent/phase11_3/01_omitted_patent_verification.md`
**Phase Baseline**: Phase 11.2 (`086df498b71db13916f389125651c4c57f080863`), Frozen Architecture (`b53f75e4ead064d98a018516178eb2fbe0af6bee`)
**Audit Cutoff Date**: October 19, 2026
**Status**: COMPLETE — PRIMARY-SOURCE AUDIT & TECHNICAL DISCLOSURE MAPPING (TECHNICAL RESEARCH ONLY; NO LEGAL OPINION)

---

## 1. Executive Summary & Purpose

Phase 11.3 executes a targeted investigation of two material omitted earlier patent references identified during prior-art integrity audits, reverifies the complete publication and grant lineage for the Cisco generative honeypot family, and evaluates their technical impact on the CloudDecept architecture.

In accordance with strict research protocols:
- Neither reference is assumed or asserted to anticipate or invalidate any claim.
- All determinations represent technical disclosure mappings evaluated under the standard: *"Within the verified references reviewed, technical overlap is identified on [X]; elements [Y] remain not located."*
- Full qualification remains subject to the **Inventor Critical-Date Blocker**.

---

## 2. Omitted Patent 1: Amazon Technologies, Inc. (`PAT-009`)

### 2.1. Primary-Source Bibliographic Identification
- **Patent Number**: `US 11,050,787 B1`
- **Application Number**: `US 15/694,425`
- **Filing Date**: September 1, 2017
- **Earliest Priority Date**: September 1, 2017
- **Grant / Publication Date**: June 29, 2021
- **Patent Status**: Active / Granted
- **Assignee / Applicant**: Amazon Technologies, Inc. (Seattle, WA)
- **Inventor**: Nima Sharifi Mehr
- **Title**: *Adaptive configuration and deployment of honeypots in virtual networks*
- **CPC / IPC Classifications**: `H04L 63/1408`, `G06F 21/53`, `H04L 63/1491`
- **Primary URL**: `https://patents.google.com/patent/US11050787B1/en`

### 2.2. Verified Technical Disclosures
A primary-source inspection of the complete patent specification and claims reveals the following disclosed mechanisms:
1. **Virtual Network Profiling**: Scans and analyzes user-associated virtual networks (e.g., AWS Virtual Private Clouds / VPCs) to identify virtual machine instances, operating systems, service functions, and network topologies (Claims 1, 5, 12).
2. **Template-Based Honeypot Selection**: Stores a plurality of preconfigured honeypot templates in an electronic data store and selects a template whose properties (OS, service role) match the profiled properties of real VMs in the virtual network (Claims 1, 5, 20).
3. **API-Driven Dynamic Honeypot Deployment**: Submits virtual machine images corresponding to selected templates via Application Programming Interfaces (APIs) of a cloud compute service (e.g., EC2) to launch honeypots within the customer's virtual network (Claims 3, 5, 6).
4. **Resemblance to Real Storage Content**: Profiles items of content in attached cloud storage and generates synthetic content items for the honeypot using content templates from a template repository to match real storage characteristics (Claims 8, 16, 17, 18).
5. **Network Topology Emulation**: Connects deployed honeypots in a network configuration selected to emulate the multi-tier network configuration of real virtual machines (Claims 1, 5, 12).
6. **Adaptive Reconfiguration Upon Network Changes**: Continuously monitors the virtual network; upon determining that a new virtual machine or service function has appeared that was not previously detected, automatically launches an additional matching honeypot from the template store (Claim 10).

### 2.3. Undisclosed Elements in US 11,050,787 B1
The document was inspected for generative artificial intelligence, forensic validation, and pipeline orchestration. The following CloudDecept elements are **NOT LOCATED**:
- **Generative AI / LLMs**: Zero disclosure of large language models, neural network generation, or generative synthetic text.
- **Behavioral Complexity Scoring (`BCS`)**: Does not compute multi-factor session complexity orthogonal to threat severity.
- **Deterministic Forensic Validation (`FOV`)**: Lacks 18-field schema verification, protected-fact conflict detection, and deterministic fact overrides.
- **Validated Decision-State Boundary**: Lacks separation between generative analysis prose and operational execution state.
- **Dual Tamper-Evident Identity (`CFE` & `ACX`)**: Telemetry is logged standardly; lacks dual SHA-256 digests separating evidence staleness from analysis-context staleness.
- **Bounded Cross-Tier Fallback (`CTO`)**: Contains no multi-tier execution graph or fail-safe rule fallback.

---

## 3. Omitted Patent 2: The MITRE Corporation (`PAT-010`)

### 3.1. Primary-Source Bibliographic Identification
- **Pre-Grant Publication Number**: `US 2023/0262073 A1`
- **Application Number**: `US 17/671,203`
- **Filing Date**: February 14, 2022
- **Earliest Priority Date**: February 14, 2022
- **Pre-Grant Publication Date**: August 17, 2023
- **Patent Grant Number**: `US 12,425,417 B2`
- **Patent Status**: Granted
- **Assignee / Applicant**: The MITRE Corporation (McLean, VA)
- **Inventors**: Ray-Yuan Sheu, Shawn Paul Johnson, Cory Hall, Ronald Wayne Alford, James Raymond Morris-King
- **Title**: *Systems and methods for generation and implementation of cyber deception strategies*
- **CPC / IPC Classifications**: `H04L 63/1408`, `G06F 21/55`, `G06N 20/00`
- **Primary URL**: `https://patents.google.com/patent/US20230262073A1/en`

### 3.2. Verified Technical Disclosures
A primary-source inspection of the complete specification, 36 claims, and granted patent records reveals significant technical disclosure regarding automated deception generation:
1. **Network Surveillance & Candidate Object Ingestion**: Ingests network-state data from external surveillance services and extracts candidate objects (real files, configurations, directories) from the target network (Claims 1, 13, 25).
2. **Adversary Identification via Attack Knowledge Database**: Relates observed attacker activities to attack types using an attack knowledge base (e.g., MITRE ATT&CK framework) (Claims 5, 29).
3. **Automated Deception Strategy Generation**: Generates candidate deception actions based on selected candidate objects and identified attacks (Claims 1, 13, 25).
4. **Pre-Defined Action Templates with Placeholders**: Populates candidate deception actions using pre-defined action templates containing operational instructions and placeholders for candidate objects (Claims 6, 30).
5. **Template Ranking and Pruning**: Ranks selected pre-defined action templates based on probability of success and removes low-ranking templates (Claims 7, 8, 31, 32).
6. **Optimization & Cost-Reward Trade-Offs**: Applies optimization algorithms configured to maximize defensive reward and minimize execution cost (quantified as implementation time and system overhead) (Claims 1, 9, 10, 13, 21, 22, 25, 33, 34).
7. **Multi-Domain Deception Types**: Generates decoy files, decoy accounts, decoy credentials, decoy processes, and deceptive network responses.
8. **Closed-Loop Pattern Detection & State Feedback**: Receives subsequent network state information, detects patterns between network state and deployed deception actions, and dynamically modifies the optimization process and subsequent deception actions (Claims 12, 24, 36).

### 3.3. Undisclosed Elements in US 2023/0262073 A1 / US 12,425,417 B2
While MITRE discloses extensive automated strategy generation and template-based execution, the following CloudDecept architectural elements are **NOT LOCATED**:
- **Deterministic Protected-Fact Output Validation (`FOV`)**: MITRE optimizes actions based on statistical cost/reward models; it does not implement deterministic 18-field schema validation, protected-fact conflict tables, or programmatic overrides preventing hallucinations from entering analytical output.
- **Validated Decision-State Boundary**: In MITRE, optimization outputs are executed directly or ranked; there is no structural boundary isolating natural-language generative interpretations from operational deception state.
- **Dual Tamper-Evident Identity (`CFE` vs `ACX`)**: MITRE maintains surveillance state logs but does not compute separate SHA-256 evidence digests and analysis-context digests to enforce staleness gates before capability execution.
- **Hierarchical Pre-Generative Complexity Routing (`HAR` / `BCS`)**: MITRE does not compute non-semantic behavioral complexity scores orthogonal to threat severity to route telemetry to a zero-token deterministic rule engine before model invocation.
- **Bounded Generative Tier Fallback (`CTO`)**: MITRE does not enforce a strict ceiling of two generative attempts or directed acyclic rule fallback upon provider failure.

---

## 4. Cisco Patent Family Complete Continuation & Grant Lineage

Phase 11.2 recorded application numbers `US 18/393,487` and `US 19/299,880`. The complete publication and grant identifiers were verified against USPTO and Google Patents primary records:

### 4.1. Parent Application (`PAT-001`)
- **Application Number**: `US 18/393,487`
- **Filing Date**: December 21, 2023 (Priority: March 31, 2023)
- **Pre-Grant Publication Number**: `US 2024/0333765 A1` (Published: October 3, 2024)
- **Patent Grant Number**: `US 12,423,441 B2` (Issued: September 23, 2025)
- **Patent Title**: *Method for using generative large language models (LLM) for cybersecurity deception and honeypots*
- **Assignee**: Cisco Technology, Inc. (San Jose, CA)
- **Inventors**: David Arthur McGrew, Hugo Mike Latapie, Blake Harrell Anderson

### 4.2. Child / Continuation Application
- **Application Number**: `US 19/299,880`
- **Filing Date**: August 14, 2025
- **Continuity Relationship**: Continuation of US Application No. 18/393,487 under 35 U.S.C. §120
- **Pre-Grant Publication Number**: `US 2025/0371167 A1` (Published: December 4, 2025)
- **Patent Status**: Pending Under Examination
- **Assignee**: Cisco Technology, Inc.
- **Inventors**: David Arthur McGrew, Hugo Mike Latapie, Blake Anderson

### 4.3. International / PCT Family Status
- A re-audit of WIPO Patentscope and Global Dossier confirms that no PCT application was filed or published for this family.
- **Preserved Status**:
  ```
  NO VERIFIED PCT FAMILY MEMBER LOCATED IN THIS SEARCH
  ```

---

## 5. Comparative Technical Synthesis

```
+---------------------------------------------------------------------------------------------------------+
| COMPARATIVE PRIOR-ART FEATURE MAPPING                                                                   |
+------------------------------------+------------------+-----------------------+-------------------------+
| Feature Area                       | Amazon (PAT-009) | MITRE (PAT-010)       | Cisco (PAT-001)         |
+------------------------------------+------------------+-----------------------+-------------------------+
| Target Environment Profiling       | EXPLICIT (VPC)   | EXPLICIT (Network)    | NOT LOCATED             |
| Decoy Asset Instantiation          | EXPLICIT (VMs)   | EXPLICIT (Files/Decoy)| EXPLICIT (Assets)       |
| Predefined Action Templates        | EXPLICIT (Images)| EXPLICIT (Templates)  | PARTIAL (Prompts)       |
| Strategy Optimization Model        | NOT LOCATED      | EXPLICIT (Cost/Reward)| NOT LOCATED             |
| Generative AI / LLM Reasoning      | NOT LOCATED      | NOT LOCATED           | EXPLICIT (LLM Deception)|
| Closed-Loop Telemetry Feedback     | EXPLICIT (VPC)   | EXPLICIT (Patterns)   | EXPLICIT (Retraining)   |
+------------------------------------+------------------+-----------------------+-------------------------+
| CLOUDDECEPT DIFFERENTIATING CORES  |                  |                       |                         |
| • Pre-Generative BCS Routing       | NOT LOCATED      | NOT LOCATED           | NOT LOCATED             |
| • Deterministic 18-Field FOV       | NOT LOCATED      | NOT LOCATED           | NOT LOCATED             |
| • Protected-Fact Tabular Override  | NOT LOCATED      | NOT LOCATED           | NOT LOCATED             |
| • Validated Decision Boundary      | NOT LOCATED      | NOT LOCATED           | NOT LOCATED             |
| • Dual-Hash Staleness Verification | NOT LOCATED      | NOT LOCATED           | NOT LOCATED             |
| • Allowlisted Capability Preconds  | NOT LOCATED      | NOT LOCATED           | NOT LOCATED             |
| • Bounded Acyclic CTO Fallback     | NOT LOCATED      | NOT LOCATED           | NOT LOCATED             |
+------------------------------------+------------------+-----------------------+-------------------------+
```

---

## 6. Official Reference Specifications for Phase 11.3 Corpus

```csv
internal_id,publication_number,application_number,grant_number,title,inventors,applicant_assignee,priority_date,filing_date,publication_date,verification_status,date_relation
PAT-009,US11050787B1,US 15/694,425,US 11,050,787 B1,"Adaptive configuration and deployment of honeypots in virtual networks","Nima Sharifi Mehr","Amazon Technologies, Inc.",2017-09-01,2017-09-01,2021-06-29,VERIFIED_PRIMARY_SOURCE,EARLIER TECHNICAL REFERENCE
PAT-010,US20230262073A1,US 17/671,203,US 12,425,417 B2,"Systems and methods for generation and implementation of cyber deception strategies","Ray-Yuan Sheu, Shawn Paul Johnson, Cory Hall, Ronald Wayne Alford, James Raymond Morris-King","The MITRE Corporation",2022-02-14,2022-02-14,2023-08-17,VERIFIED_PRIMARY_SOURCE,EARLIER TECHNICAL REFERENCE
```
