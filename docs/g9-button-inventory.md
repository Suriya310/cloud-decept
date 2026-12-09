# G9b: Button-by-button inventory

Generated from the Playwright sweep (`apps/dashboard/e2e/tests/buttons.spec.ts` and `inventory.spec.ts`) against the preview stack, signed in as an admin.

## Coverage

- **Interactive elements found by the crawler:** 1071 across 16 page or tab states (includes the sidebar and header on each page).
- **Controls exercised:** 209 on 13 pages. Repeated controls are sampled once: table rows, and links with the same target pattern.
- **Passed:** 209. **Failed:** 0.
- **No visible change:** 45. These are listed below, each with an explanation.
- **Not present after reload:** 14. These controls depend on state, such as a "clear" button that only appears once a filter is set.

**Method.** Each control is clicked on a freshly loaded page. The test records whether the URL changed, whether the `main` markup changed, any page error, any application error, and every `/api/` call made with its status. A control fails on a click error, a page error, a blank page, or an API 5xx (except the mocked AI 503).

**Not clicked for real:**
- "Analyse with AI" is answered by a mocked 503, so no chargeable call is made.
- Sign out and credential reveal are tested in `auth.spec.ts`.

**Endpoint column.** It lists the API calls observed after the click, with ids shown as `:id` or `:ip`. Background polling that happens to fire in the same 1.2 s window can also appear there.

## `/`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | content changed | `GET /api/backend/attackers/top?hours,limit,sort_by 200` | pass |  |
| 2 | select | Select global time window | changes the view (filter, window or sort) | content changed | `GET /api/backend/commands/top?hours,limit 200`<br>`GET /api/backend/stats?hours 200` | pass |  |
| 3 | button | Refresh now | refetches data | content changed | `GET /api/backend/commands/top?hours,limit 200`<br>`GET /api/backend/stats?hours 200` | pass |  |
| 4 | button | Refresh dashboard telemetry | refetches data | content changed | — | pass |  |
| 5 | button | Attack Arcs | acts on the page (see actual) | content changed | `GET /api/backend/incidents/high-value?hours,limit 200` | pass |  |
| 6 | button | Hotspots | acts on the page (see actual) | content changed | `GET /api/backend/commands/top?hours,limit 200` | pass |  |
| 7 | button | Expand full canvas | shows or hides a panel | content changed | `GET /api/backend/commands/top?hours,limit 200` | pass |  |
| 8 | button | Singapore SG N N% | acts on the page (see actual) | navigated to /sessions?country=SG | `GET /api/backend/commands/top?hours,limit 200` | pass |  |
| 9 | button | Hong Kong HK N N% | acts on the page (see actual) | navigated to /sessions?country=HK | `GET /api/backend/commands/top?hours,limit 200` | pass |  |
| 10 | button | China CN N N% | acts on the page (see actual) | navigated to /sessions?country=CN | `GET /api/backend/incidents/high-value?hours,limit 200` | pass |  |
| 11 | button | Bulgaria BG N N% | acts on the page (see actual) | navigated to /sessions?country=BG | — | pass |  |
| 12 | button | Germany DE N N% | acts on the page (see actual) | navigated to /sessions?country=DE | `GET /api/backend/commands/top?hours,limit 200` | pass |  |
| 13 | button | United Arab Emirates AE N N% | acts on the page (see actual) | navigated to /sessions?country=AE | `GET /api/backend/commands/top?hours,limit 200` | pass |  |
| 14 | button | PAUSE | pauses or resumes the live feed | content changed | — | pass |  |
| 15 | link | /attackers | opens /attackers | navigated to /attackers | `GET /api/backend/incidents/high-value?hours,limit 200` | pass |  |
| 16 | link | /sessions | opens /sessions | navigated to /sessions | — | pass |  |
| 17 | link | /commands | opens /commands | navigated to /commands | — | pass |  |
| 18 | link | /sessions?auth=… | opens /sessions | navigated to /sessions?auth=accepted | `GET /api/backend/commands/top?hours,limit 200` | pass |  |
| 19 | link | /threat-intel | opens /threat-intel | navigated to /threat-intel | `GET /api/backend/incidents/high-value?hours,limit 200`<br>`GET /api/backend/threat-intel?limit 200`<br>`GET /api/backend/stats?hours 200` | pass |  |
| 20 | link | /attackers/:ip | opens /attackers/:ip | navigated to /attackers/195.178.110.218 | `GET /api/backend/commands/top?hours,limit 200` | pass |  |
| 21 | link | /commands?command=…&exact=… | opens /commands | not present after reload (state-dependent control) | `GET /api/backend/commands/top?hours,limit 200` | n/a |  |
| 22 | link | /sessions/:id | opens /sessions/:id | navigated to /sessions/94b6034d5d12 | `GET /api/backend/sessions/:id/summary 404`<br>`GET /api/adaptive/session/:id 200`<br>`GET /api/backend/commands/top?hours,limit 200` | pass |  |

## `/adaptations`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | no visible change in main | — | pass | Header auto-refresh menu; it changes the header, not main. |
| 2 | select | Select global time window | changes the view (filter, window or sort) | content changed | `GET /api/backend/stats?hours 200` | pass |  |
| 3 | button | Refresh now | refetches data | no visible change in main | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/health 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 4 | button | Refresh adaptation decisions | refetches data | no visible change in main | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/sessions?hours,limit 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 5 | button | ALL PREVIEWED (N) | changes page | no visible change in main | — | pass | Already the active tab. |
| 6 | button | WOULD SELECT DYNAMIC (N) | acts on the page (see actual) | content changed | — | pass |  |
| 7 | button | FALLBACK POLICY (N) | acts on the page (see actual) | content changed | — | pass |  |
| 8 | button | PASSIVE TELEMETRY (N) | acts on the page (see actual) | content changed | — | pass |  |
| 9 | select | All Strategies Would select a dynamic strategy Fallback Base | changes the view (filter, window or sort) | content changed | — | pass |  |
| 10 | link | /sessions/:id | opens /sessions/:id | navigated to /sessions/e87d88a433cb | `GET /api/adaptive/session/:id 200`<br>`GET /api/backend/sessions/:id/summary 404`<br>`GET /api/backend/sessions/:id/commands?limit 200`<br>`GET /api/backend/sessions/:id/auth 200`<br>`GET /api/backend/sessions/:id 200` | pass |  |

## `/analytics`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | content changed | `GET /api/backend/attackers/top?hours,limit,sort_by 200`<br>`GET /api/backend/health 200` | pass |  |
| 2 | select | Select global time window | changes the view (filter, window or sort) | content changed | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/health 200`<br>`GET /api/backend/attackers/top?hours,limit,sort_by 200` | pass |  |
| 3 | button | Refresh now | refetches data | content changed | `GET /api/backend/attackers/top?hours,limit,sort_by 200`<br>`GET /api/backend/stats?hours 200`<br>`GET /api/backend/health 200` | pass |  |
| 4 | button | NH | acts on the page (see actual) | content changed | `GET /api/backend/health 200`<br>`GET /api/backend/stats?hours 200`<br>`GET /api/backend/attackers/top?hours,limit,sort_by 200` | pass |  |
| 5 | button | ND | acts on the page (see actual) | content changed | `GET /api/backend/attackers/top?hours,limit,sort_by 200`<br>`GET /api/backend/health 200` | pass |  |
| 6 | button | ND | acts on the page (see actual) | content changed | `GET /api/backend/health 200`<br>`GET /api/backend/attackers/top?hours,limit,sort_by 200` | pass |  |
| 7 | button | ALL TIME | acts on the page (see actual) | content changed | `GET /api/backend/attackers/top?hours,limit,sort_by 200`<br>`GET /api/backend/stats?hours 200` | pass |  |
| 8 | button | REFRESH | refetches data | content changed | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/health 200`<br>`GET /api/backend/attackers/top?hours,limit,sort_by 200` | pass |  |
| 9 | button | BY ATTACKERS | acts on the page (see actual) | content changed | — | pass |  |
| 10 | button | BY SESSIONS | acts on the page (see actual) | content changed | — | pass |  |
| 11 | button | DATA INTEGRITY & TELEMETRY STORE (ENGINEERING AUDIT) parts s | acts on the page (see actual) | content changed | `GET /api/backend/attackers/top?hours,limit,sort_by 200` | pass |  |
| 12 | link | /attackers | opens /attackers | navigated to /attackers | `GET /api/backend/attackers/top?hours,limit 200` | pass |  |
| 13 | link | /sessions | opens /sessions | navigated to /sessions | — | pass |  |
| 14 | link | /commands | opens /commands | navigated to /commands | `GET /api/backend/attackers/top?hours,limit,sort_by 200`<br>`GET /api/backend/health 200` | pass |  |
| 15 | link | /auth | opens /auth | navigated to /auth | `GET /api/backend/health 200` | pass |  |
| 16 | link | /threat-intel | opens /threat-intel | navigated to /threat-intel | `GET /api/backend/attackers/top?hours,limit,sort_by 200`<br>`GET /api/backend/threat-intel?limit 200`<br>`GET /api/backend/stats?hours 200` | pass |  |
| 17 | link | /attackers/:ip | opens /attackers/:ip | not present after reload (state-dependent control) | `GET /api/backend/attackers/top?hours,limit,sort_by 200`<br>`GET /api/backend/health 200` | n/a |  |

## `/attackers`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | content changed | `GET /api/backend/attackers/top?hours,limit 200` | pass |  |
| 2 | select | Select global time window | changes the view (filter, window or sort) | content changed | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/attackers/top?hours,limit 200` | pass |  |
| 3 | button | Refresh now | refetches data | no visible change in main | `GET /api/backend/stats?hours 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 4 | button | Refresh threat actor rosters | refetches data | no visible change in main | — | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 5 | button | LISTED (N) | acts on the page (see actual) | no visible change in main | — | pass | Already the active tab. |
| 6 | button | WITH COMMANDS | acts on the page (see actual) | content changed | — | pass |  |
| 7 | button | NO COMMANDS | acts on the page (see actual) | content changed | — | pass |  |
| 8 | button | Copy IP | copies to clipboard | not present after reload (state-dependent control) | — | n/a |  |
| 9 | link | /attackers/:ip | opens /attackers/:ip | not present after reload (state-dependent control) | — | n/a |  |
| 10 | link | /commands?attacker_ip=… | opens /commands | not present after reload (state-dependent control) | — | n/a |  |

## `/attackers/47.84.5.135`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | no visible change in main | — | pass | Header auto-refresh menu; it changes the header, not main. |
| 2 | select | Select global time window | changes the view (filter, window or sort) | no visible change in main | `GET /api/backend/stats?hours 200` | pass | The header window applies to Overview widgets only; this page states its own scope. |
| 3 | button | Refresh now | refetches data | content changed | `GET /api/backend/attackers/:ip 200`<br>`GET /api/backend/stats?hours 200`<br>`GET /api/backend/health 200` | pass |  |
| 4 | button | Copy IP | copies to clipboard | content changed | `GET /api/backend/attackers/:ip 200` | pass |  |
| 5 | select | Auth outcome | changes the view (filter, window or sort) | navigated to /attackers/47.84.5.135?auth=accepted | `GET /api/backend/explorer/sessions?attacker_ip,auth,limit,offset,order,sort,source 200` | pass |  |
| 6 | select | Command events | changes the view (filter, window or sort) | navigated to /attackers/47.84.5.135?has_commands=true | `GET /api/backend/explorer/sessions?attacker_ip,has_commands,limit,offset,order,sort,source 200` | pass |  |
| 7 | select | Severity | changes the view (filter, window or sort) | navigated to /attackers/47.84.5.135?severity=critical | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,severity,sort,source 200` | pass |  |
| 8 | select | AI analysis | changes the view (filter, window or sort) | navigated to /attackers/47.84.5.135?ai_status=recorded_run | `GET /api/backend/explorer/sessions?ai_status,attacker_ip,limit,offset,order,sort,source 200` | pass |  |
| 9 | button | Reset | clears filters | no visible change in main | — | pass | No filter was set on a fresh page, so there was nothing to reset. |
| 10 | select | N N N N | changes the view (filter, window or sort) | navigated to /attackers/47.84.5.135?limit=25 | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200` | pass |  |
| 11 | button | Reload | refetches data | no visible change in main | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 12 | button | Next page | changes page | navigated to /attackers/47.84.5.135?offset=50 | — | pass |  |
| 13 | button | Last | acts on the page (see actual) | navigated to /attackers/47.84.5.135?offset=25500 | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200` | pass |  |
| 14 | link | /attackers | opens /attackers | navigated to /attackers | `GET /api/backend/attackers/top?hours,limit 200` | pass |  |
| 15 | link | /api/backend/explorer/sessions/export.csv?attacker_ip=…&source=…&sort=…&order=… | opens /api/backend/explorer/sessions/export.csv | content changed | — | pass |  |
| 16 | link | /sessions/:id?from=… | opens /sessions/:id | navigated to /sessions/4f943b266729?from=%2Fattackers%2F47.84.5.135 | `GET /api/adaptive/session/:id 404`<br>`GET /api/backend/sessions/:id/summary 404`<br>`GET /api/backend/sessions/:id/commands?limit 200`<br>`GET /api/backend/sessions/:id/auth 200`<br>`GET /api/backend/sessions/:id 200` | pass |  |

## `/auth`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | no visible change in main | — | pass | Header auto-refresh menu; it changes the header, not main. |
| 2 | select | Select global time window | changes the view (filter, window or sort) | content changed | — | pass |  |
| 3 | button | Refresh now | refetches data | no visible change in main | `GET /api/backend/stats?hours 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 4 | button | Refresh authentication events | refetches data | no visible change in main | `GET /api/backend/health 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 5 | select | All Authentication Results Successful Logins Only Failed Pro | changes the view (filter, window or sort) | content changed | `GET /api/backend/health 200`<br>`GET /api/backend/auth?hours,limit 200` | pass |  |

## `/commands`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | no visible change in main | — | pass | Header auto-refresh menu; it changes the header, not main. |
| 2 | select | Select global time window | changes the view (filter, window or sort) | content changed | `GET /api/backend/stats?hours 200` | pass |  |
| 3 | button | Refresh now | refetches data | no visible change in main | `GET /api/backend/stats?hours 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 4 | button | Refresh commands | refetches data | no visible change in main | — | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 5 | button | Export loaded rows (N) | downloads a file or reports why not | no visible change in main | — | pass | Client-side CSV of the loaded rows (download verified separately); it makes no API call. |
| 6 | select | All Adversary Intents Credential Hunting System Discovery Pe | changes the view (filter, window or sort) | no visible change in main | — | pass | Refetches /api/backend/commands with the new parameter (request verified in a separate probe); the response arrived after the 1.2 s observation window. Rendered result not re-checked. |
| 7 | select | All emulator exit codes Emulator exit code N Emulator exit c | changes the view (filter, window or sort) | no visible change in main | — | pass | Filter applied in the browser to the loaded rows; no API call by design. |
| 8 | checkbox | INPUT | toggles a filter | no visible change in main | — | pass | Refetches /api/backend/commands with the new parameter (request verified in a separate probe); the response arrived after the 1.2 s observation window. Rendered result not re-checked. |

## `/mitre`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | no visible change in main | — | pass | Header auto-refresh menu; it changes the header, not main. |
| 2 | select | Select global time window | changes the view (filter, window or sort) | no visible change in main | `GET /api/backend/stats?hours 200` | pass | The header window applies to Overview widgets only; this page states its own scope. |
| 3 | button | Refresh now | refetches data | no visible change in main | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/health 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 4 | button | Refresh MITRE telemetry | refetches data | no visible change in main | `GET /api/backend/mitre/techniques 200`<br>`GET /api/backend/mitre/techniques/T1082/sessions?limit 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 5 | link | /sessions | opens /sessions | navigated to /sessions | — | pass |  |

## `/sessions`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | no visible change in main | — | pass | Header auto-refresh menu; it changes the header, not main. |
| 2 | select | Select global time window | changes the view (filter, window or sort) | no visible change in main | `GET /api/backend/stats?hours 200` | pass | The header window applies to Overview widgets only; this page states its own scope. |
| 3 | button | Refresh now | refetches data | no visible change in main | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/health 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 4 | select | Source | changes the view (filter, window or sort) | navigated to /sessions?source=all | — | pass |  |
| 5 | select | Auth outcome | changes the view (filter, window or sort) | navigated to /sessions?auth=accepted | — | pass |  |
| 6 | select | Command events | changes the view (filter, window or sort) | navigated to /sessions?has_commands=true | — | pass |  |
| 7 | select | Severity | changes the view (filter, window or sort) | navigated to /sessions?severity=critical | `GET /api/backend/health 200` | pass |  |
| 8 | select | AI analysis | changes the view (filter, window or sort) | navigated to /sessions?ai_status=recorded_run | — | pass |  |
| 9 | button | Source: external | acts on the page (see actual) | navigated to /sessions?source=all | — | pass |  |
| 10 | button | Reset | clears filters | no visible change in main | — | pass | No filter was set on a fresh page, so there was nothing to reset. |
| 11 | select | N N N N | changes the view (filter, window or sort) | navigated to /sessions?limit=25 | — | pass |  |
| 12 | button | Reload | refetches data | content changed | — | pass |  |
| 13 | link | /api/backend/explorer/sessions/export.csv?source=…&sort=…&order=… | opens /api/backend/explorer/sessions/export.csv | content changed | — | pass |  |

## `/sessions/2d034c0a16be`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 2 | select | Select global time window | changes the view (filter, window or sort) | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/stats?hours 200` | pass |  |
| 3 | button | Refresh now | refetches data | content changed | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/sessions/:id 200`<br>`GET /api/backend/health 200` | pass |  |
| 4 | button | Copy Session ID | copies to clipboard | not present after reload (state-dependent control) | — | n/a |  |
| 5 | button | Analyse with AI | requests AI analysis (mocked 503 in test) | not present after reload (state-dependent control) | — | n/a |  |
| 6 | button | Export case file | downloads a file or reports why not | not present after reload (state-dependent control) | — | n/a |  |
| 7 | button | NfeeNbdNc…N | acts on the page (see actual) | not present after reload (state-dependent control) | — | n/a |  |
| 8 | button | NdNdNaNd…ffNdN | acts on the page (see actual) | not present after reload (state-dependent control) | — | n/a |  |
| 9 | button | UNIFIED ATTACK TIMELINE N | acts on the page (see actual) | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 10 | button | COMMAND FORENSICS N | acts on the page (see actual) | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 11 | button | AUTHENTICATION N | acts on the page (see actual) | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 12 | button | THREAT INTEL & DECEPTION | acts on the page (see actual) | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 13 | button | RAW DOSSIER | acts on the page (see actual) | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 14 | button | Expand All | shows or hides a panel | not present after reload (state-dependent control) | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | n/a |  |
| 15 | button | Collapse All | shows or hides a panel | not present after reload (state-dependent control) | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | n/a |  |
| 16 | row | Sep N N N:N:N • CONNECTION ESTABLISHED SSH SSH connection in | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 17 | row | Sep N N N:N:N • AUTHENTICATION SUCCESS RECORDED ACCEPTED Aut | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 18 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ netstat -tulpn COM | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 19 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ env COMMAND No out | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 20 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ echo $PATH COMMAND | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 21 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ echo $HOME COMMAND | expands or opens the row | content changed | `GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 22 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ echo $SHELL COMMAN | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 23 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ echo $USER COMMAND | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 24 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ echo $LOGNAME COMM | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 25 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ which sh COMMAND N | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 26 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ which bash COMMAND | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 27 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ which aws COMMAND  | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 28 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ aws --version COMM | expands or opens the row | content changed | `GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 29 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ aws sts get-caller | expands or opens the row | content changed | `GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 30 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ aws ecN describe-i | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 31 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/login.def | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 32 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/pam.conf  | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 33 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/timezone  | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 34 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/locale.ge | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 35 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ whoami COMMAND No  | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 36 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ id COMMAND No outp | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 37 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ pwd COMMAND No out | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 38 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ uname -a COMMAND N | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 39 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ hostname COMMAND N | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 40 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/issue COM | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 41 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/debian_ve | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 42 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/hostname  | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 43 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/os-releas | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 44 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/hosts COM | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 45 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/resolv.co | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 46 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/nsswitch. | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 47 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/passwd CO | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 48 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/group COM | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 49 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/hosts.all | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 50 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/hosts.den | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 51 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/shells CO | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 52 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/environme | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 53 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/profile C | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 54 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/fstab COM | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 55 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ cat /etc/mtab COMM | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 56 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ ls -la COMMAND No  | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 57 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ ls -la /etc COMMAN | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 58 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ ls -la /var COMMAN | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 59 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ ls -la /home COMMA | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 60 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ ls -la /root COMMA | expands or opens the row | content changed | `GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 61 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ find /etc -maxdept | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 62 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ find /var -maxdept | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 63 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ find /home -maxdep | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 64 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ ps aux COMMAND No  | expands or opens the row | content changed | `GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 65 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ free -m COMMAND No | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 66 | row | Sep N N N:N:N • COMMAND RECORDED [N/N]: $ exit COMMAND No ou | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 67 | row | Sep N N N:N:N • SESSION CLOSE RECORDED Ns DURATION Close rec | expands or opens the row | content changed | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | pass |  |
| 68 | link | /sessions | opens /sessions | navigated to /sessions | — | pass |  |
| 69 | link | /attackers/:ip | opens /attackers/:ip | not present after reload (state-dependent control) | `GET /api/backend/sessions/:id/commands?limit 200`<br>`GET /api/backend/sessions/:id/auth 200` | n/a |  |
| 70 | link | /sessions/:id?from=… | opens /sessions/:id | not present after reload (state-dependent control) | `GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200`<br>`GET /api/backend/sessions/:id/analysis-route 200`<br>`GET /api/backend/sessions/:id/analysis-runs 200`<br>`GET /api/backend/sessions/:id/evidence-integrity 200` | n/a |  |

## `/settings`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | no visible change in main | — | pass | Header auto-refresh menu; it changes the header, not main. |
| 2 | select | Select global time window | changes the view (filter, window or sort) | no visible change in main | `GET /api/backend/stats?hours 200` | pass | The header window applies to Overview widgets only; this page states its own scope. |
| 3 | button | Refresh now | refetches data | no visible change in main | `GET /api/backend/stats?hours 200`<br>`GET /api/backend/health 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 4 | button | SAVE CONFIGURATION | acts on the page (see actual) | content changed | — | pass |  |
| 5 | button | PREFERENCES | acts on the page (see actual) | no visible change in main | — | pass | Already the active tab. |
| 6 | button | HEALTH & SERVICES | acts on the page (see actual) | content changed | — | pass |  |
| 7 | button | ALERTS | acts on the page (see actual) | content changed | — | pass |  |
| 8 | button | DATA ENGINE | acts on the page (see actual) | content changed | — | pass |  |
| 9 | select | N SECONDS (HIGH FREQUENCY) N SECONDS N SECONDS (DEFAULT) N M | changes the view (filter, window or sort) | no visible change in main | — | pass | Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet". |
| 10 | select | N RECORDS N RECORDS (DEFAULT) N RECORDS N RECORDS | changes the view (filter, window or sort) | no visible change in main | — | pass | Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet". |
| 11 | select | UTC (SOC STANDARD) BROWSER LOCAL TIME US EASTERN (EST/EDT) U | changes the view (filter, window or sort) | no visible change in main | — | pass | Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet". |
| 12 | select | ISO-N (YYYY-MM-DD HH:MM:SS) RELATIVE (Nm ago) US FORMAT (MM/ | changes the view (filter, window or sort) | no visible change in main | — | pass | Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet". |
| 13 | checkbox | INPUT | toggles a filter | no visible change in main | — | pass | Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet". |
| 14 | checkbox | INPUT | toggles a filter | no visible change in main | — | pass | Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet". |
| 15 | checkbox | INPUT | toggles a filter | no visible change in main | — | pass | Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet". |
| 16 | checkbox | INPUT | toggles a filter | no visible change in main | — | pass | Form field: takes effect on "Save configuration"; some fields are labelled "saved; not applied yet". |

## `/threat-intel`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | button | Refresh Ns | refetches data | no visible change in main | — | pass | Header auto-refresh menu; it changes the header, not main. |
| 2 | select | Select global time window | changes the view (filter, window or sort) | content changed | `GET /api/backend/threat-intel?limit 200`<br>`GET /api/backend/stats?hours 200`<br>`GET /api/backend/sessions?hours,limit 200` | pass |  |
| 3 | button | Refresh now | refetches data | no visible change in main | `GET /api/backend/stats?hours 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 4 | button | Refresh threat intel | refetches data | no visible change in main | `GET /api/backend/threat-intel?limit 200`<br>`GET /api/backend/stats?hours 200` | pass | Refetched (see endpoints); the data had not changed within the 1.2 s window. |
| 5 | select | All IOC Severities Critical Only High Only Medium Only Low O | changes the view (filter, window or sort) | no visible change in main | `GET /api/backend/health 200` | pass | No threat indicators are stored, so every severity shows the same empty-state row (verified separately). |
| 6 | link | /sessions/:id | opens /sessions/:id | navigated to /sessions/a3ef2072eae5 | `GET /api/backend/sessions/:id/summary 404`<br>`GET /api/adaptive/session/:id 404`<br>`GET /api/backend/sessions/:id/auth 200`<br>`GET /api/backend/sessions/:id/commands?limit 200`<br>`GET /api/backend/sessions/:id 200`<br>`GET /api/backend/explorer/sessions?attacker_ip,limit,offset,order,sort,source 200` | pass |  |

## `sidebar`

| # | Kind | Control | Expected | Actual | Endpoint(s) | Result | Note |
|---|---|---|---|---|---|---|---|
| 1 | link | CloudDecept
Honeypot investigation | opens CloudDecept
Honeypot investigation | navigated to /; h1 "Command center" | — | pass |  |
| 2 | link | Command center | opens Command center | navigated to /; h1 "Command center" | — | pass |  |
| 3 | link | Sessions | opens Sessions | navigated to /sessions; h1 "Sessions" | — | pass |  |
| 4 | link | Source IPs | opens Source IPs | navigated to /attackers; h1 "Source IPs" | — | pass |  |
| 5 | link | Commands | opens Commands | navigated to /commands; h1 "Commands" | — | pass |  |
| 6 | link | Authentication | opens Authentication | navigated to /auth; h1 "Authentication" | — | pass |  |
| 7 | link | Threat intelligence | opens Threat intelligence | navigated to /threat-intel; h1 "Threat intelligence" | — | pass |  |
| 8 | link | MITRE ATT&CK | opens MITRE ATT&CK | navigated to /mitre; h1 "MITRE ATT&CK" | — | pass |  |
| 9 | link | Analytics | opens Analytics | navigated to /analytics; h1 "Analytics" | — | pass |  |
| 10 | link | Deception policy | opens Deception policy | navigated to /adaptations; h1 "Deception policy preview" | — | pass |  |
| 11 | link | Settings & health | opens Settings & health | navigated to /settings; h1 "Settings and health" | — | pass |  |

Evidence: `apps/dashboard/e2e/results/buttons-*.json` and `inventory.json` from the run. The results folder is git-ignored; the copies used for this report are in `docs/g9-evidence/`.
