# CloudDecept Dashboard Overhaul: Final Report

**Date:** 2026-12-09
**Branch:** `v1-runtime-fix/redis-retention`. Audit baseline was `f604ecd`; final commit is `d9806f9`.

**Running images**

| Service | Image | ID |
|---|---|---|
| Dashboard | `cloud-decept-dashboard:g8-d9806f9` | `b7dff2221977` |
| API | `cloud-decept-backend-api:g6-01f3197` | `05f898dbe073` |

**Protected references (unchanged):**
- `patent-development` = `21b39c9c…`
- `clouddecept-architecture-v1` = `b53f75e4…`
- No file under `experiments/` or `patent/` changed between `f604ecd` and `d9806f9`.

This report states what was verified, how it was verified, and what was not. It does not claim the dashboard is perfect or complete.

---

## 1. Summary

The audit found 6 critical, 10 high, 9 medium and 4 low defects. The most serious were:
- hardcoded authentication totals (52.3 M shown; the real figure was 180,938 distinct events);
- a fabricated "Story A" case;
- session paging over duplicate rows (22 sessions shown for an IP with 25,544);
- a silent 300-row cap on every list;
- internal and test traffic counted as attacker evidence.

**Fix status**
- All critical and high defects are fixed, except C5. C5 is mitigated and labelled, with the reason documented in §3.
- 14 further defects were found and fixed during the final two groups: 6 in G7 and 8 in G8. All of them were values or statuses with no data behind them, or errors shown as empty results.

**How the fixes were made**
- Every fix is in the query, mapping or presentation layer.
- No telemetry, Redis stream, consumer group or ClickHouse/Postgres record was modified or deleted.

**Data written by this work**
- One Postgres `session_summaries` row (session `fc8fe4601601`, created 2026-12-08 17:55:26 UTC). It was produced by a GET request during the audit, before G3 made that endpoint read-only.
- That row is awaiting your decision and has not been deleted.

---

## 2. Work groups and commits

| Group | Commits | Scope |
|---|---|---|
| G1 | `6740922`, `62705c4` | Real `/stats` auth totals; one shared source classifier (external / internal / synthetic); identifier validation; distinct-row counting; `/stats` served from a 60 s cache. |
| G2 | `ff689ba`, `b7592e8` | `GET /explorer/sessions`: distinct-session paging, exact totals, server-side filters and sort, CSV export. Legacy `/sessions` auth-outcome fix. |
| G3 | `185c82a`, `884a0b8`, `da01326` | Removed fabricated and inferred values (Story A, confidence constants, "shell granted", exit-code success, about 20 hardcoded analytics numbers). Case summary made read-only. |
| G4 | `e68ce0f` | Server-paged explorer UI with URL filters, debounce and request cancellation; `/attackers/[ip]` source profile; back links. |
| G5 | `adb604b`, `d580098` | Case-file provenance: AI analysis history, evidence fingerprint, related sessions. |
| G6 | `01f3197`, `605a1cc`, `1988ef4`, `c465b58`, `cbe8dd7` | High-value incidents computed by the backend over the whole dataset; honest live and health status; window-tagged stats. |
| G7 | `70c0dfd` | Navigation, restrained visual design, responsive layout; 6 truthfulness fixes. |
| G8 | `d9806f9` | Journey and edge-case testing; 8 fixes. |

`1988ef4` failed to build and was never deployed. It was fixed forward in `c465b58`; no commit was amended.

---

## 3. Defects: status, root cause and fix

### Critical

| ID | Defect | Root cause | Status |
|---|---|---|---|
| C1 | Hardcoded auth totals | Constants seeded in `/stats`; only part of them was ever recomputed | **Fixed (G1).** Totals come from `uniqExact(event_id)`. |
| C2 | Fabricated "Story A" case and dead link | Demo content hardcoded in Overview and the case page | **Fixed (G3).** Kept as a labelled demo in the Internal/Test view only, as you decided. |
| C3 | Paging over duplicate rows | `LIMIT/OFFSET` applied before session consolidation | **Fixed (G2).** `GROUP BY session_id` before `LIMIT`, with an exact total. |
| C4 | 300-row client-side cap | No server-side filtering or paging | **Fixed (G2/G4).** |
| C5 | Adaptations page invents deception outcomes | Browser-side `determineDeceptionDecision()` | **Mitigated, not fully fixed (G3).** The page is labelled "Deception policy preview; no live apply". The adaptive engine keeps state only in memory and persists no applied decisions, so there is no source of real outcomes to show. Fixing this needs backend persistence of decisions, which was out of scope. |
| C6 | Internal and test traffic counted as attackers | Three inconsistent exclusion lists | **Fixed (G1).** One classifier, used by every endpoint. |

### High

| ID | Defect | Status |
|---|---|---|
| H1 | High-value incidents sampled only recent sessions | **Fixed (G6).** `GET /incidents/high-value` covers the whole window, with documented rules and stated reasons. |
| H2 | "Shell granted" inferred from command count | **Fixed (G1/G3).** Now `commands_observed`. |
| H3 | Command success derived from exit code 0 | **Fixed (G3).** Exit code is labelled as the emulator's value. |
| H4 | Fabricated confidence values and tactic fallbacks | **Fixed (G3).** |
| H5 | Severity chart mixed units | **Addressed (G1).** Counts are per session from stored assessments, with the source named. "Unclassified" means not assessed, and the Analytics chart excludes it. |
| H6 | Attacker links returned 404 | **Fixed (G4).** |
| H7 | Errors and truncation hidden as empty results | **Fixed (G3).** The last remnant, the adaptive-engine lookup, was fixed in G8. |
| H8 | Metrics inside one response disagreed | **Fixed (G1).** |
| H9 | "Unknown activity" counted as classified | **Fixed (G4).** |
| H10 | Orphan auth evidence invisible | **Fixed (G1).** `orphan_auth_attempts` = 10,850. |

### Medium and low

| IDs | Status |
|---|---|
| M1 (live status), M5 (map wording), M6 (status labels) | Fixed (G1/G6). |
| M2 (`/stats` slow and over-polled) | Fixed (G1 cache, G6 polling). |
| M3 (country filter) | Fixed (G2). Verified in G8: CN 23,067 on the map = 23,067 in the explorer. |
| M4 (intent spelling) | Fixed (G1). |
| M7 (SQL built from strings) | Fixed (G1). Re-verified in G8 (§7). |
| M8 (no debounce or cancellation) | Fixed (G4). |
| M9 (`Math.random` IDs) | No longer present in the source. |
| L1 (visual style) | Fixed (G7). |
| L2 (breadcrumbs, filter memory) | Fixed (G4 `from=` back links; G7/G8 breadcrumbs). |
| L3 (MITRE default) | Fixed (G7). |
| L4 (small screens) | Fixed (G7): cards below 768 px. Between 768 and 1023 px the table scrolls inside its own box. |

### Found during G7 and G8 (all fixed)

1. Analytics "14 Critical / 0 High" was hardcoded. The data says 87 / 1.
2. Analytics "Live Honeypot Ports — MONITORED" was an invented status.
3. Analytics reconciliation badges always claimed "100% reconciled". They now use the backend's balance flags.
4. Settings listed four "ENFORCED" alert rules (SIEM, Discord, PagerDuty). No alerting code exists anywhere.
5. MITRE listed unrelated command sessions as evidence of a technique, using a fallback over a 300-row fetch.
6. MITRE defaulted to T1082 and claimed a time-window scope that its endpoint does not have.
7. Analytics "ClickHouse Engine Online" was shown with the backend unreachable.
8. MITRE showed a hardcoded "LIVE ACTIVE SESSIONS: 0 … REAL-TIME STREAM IDLE" panel.
9. An unreachable adaptive engine was shown as "no state held".
10. A malformed session ID was reported as "not found in ClickHouse".
11. A skill band ("SKILL MEDIUM") was shown beside "stored severity critical". The badge now shows the number.
12. Overview duplicated the header's `/health` request.
13. Breadcrumb and navigation names disagreed ("Attackers" vs "Source IPs").
14. Decorative ping animations.

---

## 4. Inventory

**Pages (11 routes, plus `/attackers/[ip]` added in G4).** For each page: the endpoints it calls, followed by what G8 checked.

- **Command center `/`**
  - Endpoints: `/stats?hours`, `/incidents/high-value`, `/explorer/sessions` (newest 8), `/attackers/top`, `/commands/top`.
  - Checked: cards match `/stats`; incidents match the rule count.
- **Sessions `/sessions`**
  - Endpoints: `/explorer/sessions`, `/explorer/sessions/export.csv`.
  - Checked: exact totals; filters; CSV.
- **Case file `/sessions/[id]`**
  - Endpoints: `/sessions/{id}`, `/commands`, `/auth`, `/summary`, `/analysis-route`, `/analysis-runs`, `/evidence-integrity`, the adaptive engine's `/session/{id}`, and the explorer (related sessions).
  - Checked: 10 requests, no duplicates.
- **Source IPs `/attackers` and `/attackers/[ip]`**
  - Endpoints: `/attackers/top`, `/attackers/{ip}`, `/explorer/sessions?attacker_ip`.
- **Commands, Authentication, Threat intelligence, MITRE ATT&CK, Analytics, Deception policy, Settings and health**
  - Each loads without page overflow at 375 px; see §8 for what was and was not tested on them.

**Shared components:** Header (search, live-stream and health status, refresh interval, time window), Sidebar (drawer and rail), ContentShell, SessionExplorer, CaseProvenance, SourceSessionsPreview, GeographicMap.

**Button and function inventory.** There is **no exhaustive per-button inventory.** The controls exercised were the ones on the journeys in §6:
- navigation links;
- drawer open and close;
- header search;
- time window;
- explorer filters, sort, rows-per-page, CSV link;
- map country tiles;
- incident "Investigate case" links;
- case tabs and timeline expand (mouse and keyboard);
- AI history row expand;
- back links;
- the Settings Alerts tab.

The "Analyse with AI" button was **not** clicked in G8, to avoid chargeable model calls. It was verified in earlier groups.

---

## 5. Metric and query verification (ClickHouse, read-only, `uniqExact`, no FINAL)

| Check | Dashboard / API | ClickHouse |
|---|---|---|
| All distinct sessions | explorer `source=all` 224,906 | 224,906 |
| Sessions from 47.84.5.135 | 25,544 | 25,544 |
| …of which with command events | 1 | 1 |
| Sessions from 195.178.110.218 with commands | 373 | 373 |
| External sessions with commands | high-value rule 927 = explorer 927 | matches `/stats` `interactive_sessions` |
| CN sessions (external) | map 23,067 = explorer 23,067 | n/a |
| High-risk incidents | 88 = 87 critical + 1 high | `/stats` `threat_distribution` |
| Data-integrity partitions | "parts sum to total" | sessions 224,833 + 73 = 224,906; command and auth flags `true` from the backend |
| CSV export rows | 66 / 25,544 / 933, all unique `session_id` | equal to `X-Total-Count` |

---

## 6. User journeys (manual, against live data, 2026-12-09)

| Journey | Path | Result |
|---|---|---|
| A | Overview → source IP → all sessions → filter "with commands" → session → case file | **Pass.** Done for 106.195.40.123 (2 sessions) and 47.84.5.135 (25,544 → 1). The back link restores the filtered view. Related sessions show "25,543 other". |
| B | Overview → high-value incidents → incident → case file → timeline | **Pass.** Top 8 of 927, each with reasons. The 2d034c0a16be timeline has 54 events = 1 connection + 1 auth + 50 commands + 1 close + 1 stored assessment. Rows expand by keyboard. |
| C | Header search session ID → session → auth → commands → AI | **Pass.** 1 exact match. Auth shows 1 success, passwords masked. Commands show 5 of 5. |
| D | Map country → source → sessions → case file | **Pass.** CN tile → explorer `country=CN` (23,067) → 116.228.230.18 → case 509745f81672 with the same IP. |
| E | AI analysis → provider and model → validation → history | **Pass (7dc9eb4962c5).** 4 runs show tier route, provider/model (ollama qwen2.5:1.5b, gemini flash-lite, rule engine), latency, validation version fov-v1.1, evidence and context hashes, attempt log, and stored raw-output size (content not shown). |
| F | Export filtered sessions | **Pass.** Verified at the endpoint (row counts in §5) rather than through a browser download. |

These are documented manual tests. **No automated browser (end-to-end) suite was added.** The automated tests are API and unit tests plus static source checks.

---

## 7. Edge cases

| Case | Result |
|---|---|
| Malformed session ID (`<script>…`) | API 400. UI says "Invalid session ID" and renders the text inertly (no script runs). Fixed in G8. |
| Valid-format unknown session | API 404. UI says "Session not found". |
| Invalid or unknown IP | 400 "not a valid IP" / 404. The profile says "No sessions are recorded". |
| Injection-style inputs (`'`, `OR 1=1`, `sort=drop_table`, bad dates, `limit=100000`) | All rejected with 400, except the unknown `intent` parameter, which is ignored (see §11). |
| Empty results | "No sessions match these filters." |
| API unavailable (dashboard copy on a network with no backend) | Dashes, not zeros. Each panel states that it failed, and that this "does not mean there are none". Header shows "API unreachable"; datastores "unknown"; case and profile show errors with Retry. |
| Direct URL navigation and refresh | Every journey above was started or resumed from a direct URL. Filters persist in the URL. |
| Duplicate records | Totals and CSV are distinct by `session_id`. 3.4 M raw rows map to 224,906 sessions. |
| Missing fields | No country → "unknown". No IP → "none". Unscored skill → "not scored". |
| **Not tested** | Slow (as opposed to unreachable) backend; API timeout; partial failure of single endpoints other than by code review; unauthorized or expired sessions (the dashboard has no login, see §9); browsers other than Chromium. |

---

## 8. Responsive and visual checks (G7)

- **375 px:** no page-level horizontal overflow on Overview, Sessions, Source IPs, Commands, Authentication, Threat intelligence, MITRE and the case file. Deception policy and Settings were not measured at this width.
- **800 px:** checked on Sessions and Analytics only.
- **1440 px:** visual check.
- **Navigation:** the drawer opens, navigates and closes on mobile.
- **Screenshots:** before and after screenshots were taken during the work but **not saved as files.** No before/after image set accompanies this report.

---

## 9. Security verification

- Only the honeypot listener ports (2222, 2323, 8080) are bound publicly. The dashboard, API and datastores bind to 127.0.0.1 and are reached through the SSH tunnel.
- Path identifiers (session ID, IP, technique) are validated by middleware. Explorer parameters are allow-listed or validated.
- No secrets appear in code, commits or this report.
- No unauthenticated administrative action was added. "Analyse with AI" was already present; its runs are recorded.
- **There is no user authentication in the dashboard.** Access control is the SSH tunnel. Anyone with tunnel access can use "Reveal raw passwords" on captured attacker credentials. That control existed before this work and was not changed.

---

## 10. Performance (VM, `curl`, three runs each)

| Endpoint | Audit (before) | Now |
|---|---|---|
| `/stats` all-time | 3.29 s on every call | 2 ms from cache; 2.9 s cold, refreshed in the background every 60 s |
| `/stats?hours=24` | n/a | 2.85 s cold, then 2 ms |
| `/incidents/high-value` | computed in the browser from a recency sample | 2.88 s cold, then 2–3 ms |
| `/explorer/sessions` newest 50 | n/a (the old `/sessions` was wrong) | 0.85 s; 2.4 s when run alongside the other Overview requests |
| `/explorer/sessions` for 47.84.5.135 (25,544) | 0.26 s, returning a wrong 22 | 0.50 s, exact |
| `/explorer/sessions/export.csv` 25,544 rows | n/a | 1.77 s |
| `/attackers/{ip}` | 0.42 s | 0.49–0.54 s |
| `/attackers/top?limit=100` | 0.71 s | 0.16–0.30 s |
| `/commands/top` | 0.60 s | 0.59–0.63 s |
| `/sessions/{id}/case-file` | 0.18 s | 0.19–0.21 s |

**In the browser, through the SSH tunnel:**
- Overview finishes its 7 requests in about 3.8 s.
- A 50-command case file finishes its 10 requests in about 4 s.
- The 25,544-session source profile loads in about 4 s.
- No duplicate requests on these pages after G8.

The dashboard never loads more than one page of sessions (at most 500) into the browser.

---

## 11. Remaining limitations

1. **C5:** deception outcomes are a labelled preview; real decisions are not persisted by the adaptive engine.
2. **No dashboard login**; the SSH tunnel is the only access control (see §9).
3. **Not every button has been tested**; there is no exhaustive button inventory and no automated browser suite (§4, §6).
4. **Unknown explorer parameters are ignored**, not rejected. Example: `?intent=…` returns the unfiltered total. The UI never sends unknown keys, but a hand-edited URL could look filtered when it is not.
5. **`/sessions/{id}/analysis-runs`** returns 200 with zero runs for a valid-format ID that does not exist, instead of 404.
6. **MITRE technique sessions are unordered.** The backend has no `ORDER BY`; the UI says "up to 15, not ranked".
7. **Cold queries:** the newest-sessions explorer query (0.85 s alone, 2.4 s concurrent) and cold `/stats` (2.9 s) are the slowest paths.
8. **Leftover styling:** some inner labels on Analytics, Threat intelligence and Commands remain in all caps.
9. **Tablet widths:** 768–1023 px was not checked on every page.
10. **No header search on phones:** it is hidden below 640 px; the Sessions explorer's session-ID filter is the alternative.
11. **Pending decision:** the `fc8fe4601601` `session_summaries` row created during the audit (§1).

---

## 12. Tests

- **Full suite:** 526/526, run in Docker with the network disabled and no API key.
- **Added during the overhaul:**
  - `test_g3_no_fabrication`
  - `test_g4_attacker_profile`
  - `test_g5_case_file`
  - `test_g6_high_value`
  - `test_g7_dashboard_truthfulness` (15 tests)
  - `test_g8_journey_findings` (8 tests)
  - plus the G1/G2 API tests.
- Each new test file was run against the previous code to confirm it fails there:
  - G7: 14 of 15 fail;
  - G8: 8 of 8 fail.
- **Type check:** `tsc --noEmit` clean.
- **Production build:** succeeds.

---

## 13. Deployment and rollback

**Live images**

| Service | Image |
|---|---|
| Dashboard | `cloud-decept-dashboard:latest` = `g8-d9806f9` (`b7dff2221977`) |
| API | `cloud-decept-backend-api:latest` = `g6-01f3197` (`05f898dbe073`); the API did not change in G7 or G8 |

**Rollback images**

| Service | Tag | Image | Note |
|---|---|---|---|
| Dashboard | `rollback-pre-g8` | `129e237a460b` | G7 |
| Dashboard | `rollback-pre-g7` | `25129f38ccdc` | G6 |
| Dashboard | `proxy-timeout-f9f078a` | `60f1a8837fe2` | Pre-overhaul |
| API | `rollback-pre-g6` | `153570904c5a` | G5 |
| API | `rule-envelope-117c0fc` | `b2f29e070a99` | Pre-overhaul |

**Rollback steps:**
1. `docker tag <rollback-tag> cloud-decept-dashboard:latest` (or the API equivalent).
2. `docker compose -f docker-compose.yml -f docker-compose.oracle.yml up -d --no-deps --no-build dashboard` (or `backend-api`).

**Health after deployment**
- Dashboard: HTTP 200.
- `/health`: healthy (ClickHouse, PostgreSQL, Redis).
- No errors in the dashboard or API logs for the 15 minutes after deployment.
- Record counts unchanged: `analysis_runs` 10, `session_summaries` 890.
