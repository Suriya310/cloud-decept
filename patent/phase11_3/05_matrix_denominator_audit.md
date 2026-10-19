# Element Matrix Denominator & Source Document Audit
**Document Reference**: `patent/phase11_3/05_matrix_denominator_audit.md`
**Phase Baseline**: Phase 11.3 Addendum
**Audit Cutoff Date**: October 19, 2026
**Status**: COMPLETE — RECONCILIATION OF MATRIX COLUMNS VS UNDERLYING SOURCES

---

## 1. Executive Summary & Purpose

Phase 11.2 reported: *"11 references included in E1–E23 element matrix"*. However, an audit of `06_updated_element_delta_matrix.csv` indicates that column `NPL_004_CORR_llm_honeypot` consolidated three independent peer-reviewed papers into a single column.

This document formally resolves the distinction between **Matrix Columns** and **Underlying Source Documents**, ensuring that every primary publication retains its own stable reference ID and unambiguous evidentiary traceability.

---

## 2. Phase 11.2 Element Matrix Disaggregation

The 11 reference columns of `06_updated_element_delta_matrix.csv` represent **13 distinct underlying source documents**:

| Column # | Matrix Column Header | Stable Reference ID(s) | Primary Citation & Document Details | Underlying Document Count |
| :---: | :--- | :--- | :--- | :---: |
| 1 | `PAT_001_cisco` | `PAT-001` | Cisco Technology, Inc. (US 18/393,487; US 2024/0333765 A1; US 12,423,441 B2; US 2025/0371167 A1) | 1 |
| 2 | `PAT_002_qualcomm` | `PAT-002` | Qualcomm Incorporated (US 14/935,522; US 2017/0134405 A1) | 1 |
| 3 | `PAT_003_cloudflare` | `PAT-003` | Cloudflare, Inc. (US 18/898,515; US 2025/0106306 A1) | 1 |
| 4 | `PAT_005_CORR_acalvio` | `PAT-005-CORR` | Acalvio Technologies, Inc. (US 15/359,545; US 9,756,075 B1) | 1 |
| 5 | `PAT_006_CORR_illusive` | `PAT-006-CORR` | Illusive Networks Ltd. (US 16/109,811; US 10,333,977 B1) | 1 |
| 6 | `NPL_001_frugalgpt` | `NPL-001` | Chen et al., *FrugalGPT*, arXiv:2305.05176 (May 2023) | 1 |
| 7 | `NPL_002_routellm` | `NPL-002` | Ong et al., *RouteLLM*, arXiv:2406.18665 (June 2024) | 1 |
| 8 | `NPL_003_nemoguardrails`| `NPL-003` | Rebedea et al., *NeMo Guardrails*, EMNLP / arXiv:2310.10501 (Oct 2023) | 1 |
| 9 | `NPL_004_CORR_llm_honeypot` | `NPL-004-CORR1`<br>`NPL-004-CORR2`<br>`NPL-004-CORR3` | **Consolidated Column Representing 3 Independent Papers**:<br>• Sladić et al., *LLM in the Shell*, IEEE EuroS&PW (July 2024)<br>• Otal & Canbaz, *LLM Honeypot*, IEEE CNS (Sept 2024)<br>• Sajid et al., *SPADE*, arXiv:2501.00940 (Jan 2025) | **3** |
| 10 | `NPL_008_rowe` | `NPL-008` | Neil C. Rowe, *Designing Good Deceptions*, IEEE SMC (Oct 2004) | 1 |
| 11 | `NPL_2026_001_beltran_lopez`| `NPL-2026-001`| Beltrán López et al., *Computer Networks* Vol. 281, Art. 112203 (2026) | 1 |
| **TOTALS** | **11 Matrix Columns** | — | — | **13 Underlying Documents** |

---

## 3. Incorporation of Phase 11.3 Omitted Patents

In Phase 11.3, two omitted earlier patent references were independently verified and mapped in `patent/phase11_3/02_omitted_patent_element_matrix.csv`:
- `PAT-009`: Amazon Technologies, Inc. (`US 11,050,787 B1`) (1 document)
- `PAT-010`: The MITRE Corporation (`US 2023/0262073 A1` / `US 12,425,417 B2`) (1 document)

Adding these two references to the element mapping structure results in:
- **Phase 11.2 Element Matrix**: 11 Matrix Columns $\rightarrow$ **13 Underlying Source Documents**
- **Phase 11.3 Addendum Matrix**: 2 Dedicated Matrix Columns $\rightarrow$ **2 Underlying Source Documents**
- **Total Combined Element Mapping**: 13 Matrix Columns $\rightarrow$ **15 Underlying Source Documents**

---

## 4. Comprehensive Corpus Accounting Reconciliation

The total verified prior-art corpus across all research phases through Phase 11.3 is cataloged below:

| Corpus Category | Verified Reference Identifiers | Count |
| :--- | :--- | :---: |
| **Original Patents Verified** | `PAT-001` (Cisco), `PAT-002` (Qualcomm), `PAT-003` (Cloudflare) | 3 |
| **Replacement Patents Added (Phase 11.1)** | `PAT-005-CORR` (Acalvio), `PAT-006-CORR` (Illusive Networks) | 2 |
| **Omitted Earlier Patents Added (Phase 11.3)** | `PAT-009` (Amazon US11050787B1), `PAT-010` (MITRE US20230262073A1 / US12425417B2) | 2 |
| **Original NPL Verified** | `NPL-001` (FrugalGPT), `NPL-002` (RouteLLM), `NPL-003` (NeMo Guardrails), `NPL-005` (CALDERA), `NPL-006` (CoVe), `NPL-007` (Cowrie) | 6 |
| **Replacement NPL Added (Phase 11.1)** | `NPL-004-CORR1` (Sladić et al.), `NPL-004-CORR2` (Otal & Canbaz) | 2 |
| **Additional NPL Added (Phase 11.1)** | `NPL-004-CORR3` (SPADE/Sajid et al.), `NPL-008` (Rowe 2004) | 2 |
| **2026 Delta NPL Added (Phase 11.2)** | `NPL-2026-001` (Beltrán López et al., *Computer Networks* 2026) | 1 |
| **Commercial System Profiles Reviewed** | `COM-001` (Acalvio), `COM-002` (Illusive), `COM-003` (Thinkst Canary), `COM-004` (SentinelOne/Attivo) | 4 |
| **TOTAL VERIFIED TECHNICAL REFERENCES** | **Consolidated Authoritative Prior-Art Corpus** | **22** |

---

## 5. Audit Conclusion

The apparent ambiguity between "11 references" and "13 documents" is fully resolved:
- `06_updated_element_delta_matrix.csv` contains **11 matrix columns**.
- Those 11 columns map **13 distinct peer-reviewed or patent publications** because `NPL_004_CORR_llm_honeypot` groups three separate publications (`NPL-004-CORR1`, `NPL-004-CORR2`, `NPL-004-CORR3`).
- With the addition of `PAT-009` and `PAT-010` in Phase 11.3, the total verified technical reference corpus stands at **22 references**.
