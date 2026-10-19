# Prioritized Questions for Patent Counsel
**Document Reference**: `patent/phase12/12_questions_for_patent_professional.md`
**Phase Baseline**: Phase 12 — Professional-Review Handoff
**Creation Date**: October 19, 2026
**Audience**: Qualified Patent Attorney / Patent Agent
**Status**: STRATEGIC LEGAL & CLAIM-CONSTRUCTION INQUIRIES

---

## 1. Statutory Timeline, Prior Art & Public Disclosure

1. **Critical Date Determination**: Based on the timeline disclosed in `03_inventor_chronology_worksheet.md` (spanning initial prototype development, hackathon participation, and repository creation), which specific event establishes the legally operative "critical date" under 35 U.S.C. §102(a)(1) in the United States, and does any disclosure trigger an immediate forfeiture of patent rights in absolute novelty jurisdictions (e.g., EPC Article 54)?
2. **Impact of Hackathon & Public Demonstrations**: If team members demonstrated CloudDecept during a public or semi-public hackathon prior to filing:
   - Does that presentation constitute an invalidating "printed publication" or "public use" under §102(a)(1)?
   - Does the disclosure qualify for the 1-year inventor grace period exception under 35 U.S.C. §102(b)(1)(A)?
   - What specific documentary evidence (e.g., organizer non-disclosure terms, judge-only scoring criteria, attendee access restrictions) should be assembled to defend against potential public-use rejections?
3. **Legal Qualification of 2026 Prior Art**: Beltrán López et al. (*Computer Networks*, Vol. 281, Art. 112203) was published online-first on March 14, 2026, with an assigned journal issue date of May 2026. If our effective filing date or proven conception plus diligence date precedes March 14, 2026, does this paper qualify as statutory prior art under 35 U.S.C. §102(a)(1) or can it be antedated under 37 C.F.R. §1.130?

---

## 2. Inventorship, Ownership & Entity Qualification

4. **Inventorship Allocation Across Concepts**: Given that team members contributed unevenly across the four technical concepts (CORE-A routing, CORE-B evidence/validation, CORE-C deception, CORE-D integrated pipeline), which individuals legally qualify as joint inventors on a single omnibus application versus separate divisional/continuation applications under 35 U.S.C. §116?
5. **Employment and Hackathon IP Obligations**: How do standard university intellectual property policies, corporate moonlighting/invention assignment agreements, and hackathon competition terms typically intersect with title ownership for an architecture conceived in a hackathon setting? What formal assignment documents should be executed immediately?

---

## 3. Claim Scope, Structure & Differentiation Strategy

6. **Omnibus System vs. Modular Divisional Filings**: From a prosecution and valuation perspective, should CloudDecept be filed initially as a single comprehensive application centering on **CORE-D** (the integrated closed-loop pipeline) with CORE-A, CORE-B, and CORE-C pursued as dependent aspects or future divisionals, or should multiple independent applications be filed concurrently?
7. **Differentiation Against Cisco AI Honeypot Patent (`US 12,423,441 B2`)**: Cisco claims an LLM agent configured to generate commands and honeypot configurations directly from interaction prompts. How can CloudDecept's claims best be structured to highlight our deterministic validation barrier (`fov-v1`) and allowlisted registry (`dde-v1`) as an affirmative technological advance rather than a routine design choice?
8. **Differentiation Against MITRE Strategy Generation Patent (`US 12,425,417 B2`) & Amazon (`US 11,050,787 B1`)**: MITRE claims automated cyber-deception strategy generation using attack graphs, while Amazon claims adaptive honeypot deployment in virtual networks. Given this crowding, how should CORE-C be drafted to emphasize the **pre-execution cryptographic staleness gate** and **decoy modification without audit telemetry mutation** as novel patentable boundaries?
9. **Claiming CORE-A Beyond General Model-Routing Art (FrugalGPT / RouteLLM)**: General model cascade literature routes queries based on text length, prompt embeddings, or reward models. How broadly can CORE-A's pre-generative behavioral complexity scoring be recited without attracting obviousness rejections (§103) over general-purpose model cascades? Is the decoupling of analytical complexity from threat severity sufficient to establish patentable distinction?
10. **Patent Eligibility Under 35 U.S.C. §101 (Alice/Mayo Framework)**: Cybersecurity and data routing claims frequently encounter subject-matter eligibility rejections under Step 2A (abstract idea of collecting, analyzing, and routing data). What specific physical and structural limitations (e.g., containerized execution sandboxes, CPU/latency optimization metrics, cryptographic digest partitioning, network decoy socket manipulation) should be anchored into Claim 1 to secure eligibility under Step 2B?
