# G9 report: authentication, button audit, browser tests, deception findings, polish

**Branch:** `v1-runtime-fix/redis-retention`
**Date:** 2026-12-09
**Status:**
- The API is deployed.
- **The dashboard is not deployed yet.** It waits for you to create your admin account (§8).

## 1. Commits and images

| Commit | Content |
|---|---|
| `107b8a9` | G9a: dashboard authentication, allow-listed proxy, audited credential reveal, browser suite |
| `ebfa108` | Fixes to the remaining G8 issues; empty-result query; button sweep records endpoints; deception findings |
| (this commit) | Commands export scope, button inventory, this report |

| Image | Tag | ID | State |
|---|---|---|---|
| API | `g9-ebfa108` = `latest` | `9aa8baf4e4b4` | **Deployed** to `clouddecept-api` |
| API | `rollback-pre-g9` | `05f898dbe073` | The G6 image that ran before G9 |
| Dashboard | `latest` = `g8-d9806f9` | `b7dff2221977` | **Still serving** (G8) |
| Dashboard | `rollback-pre-g8` | `129e237a460b` | Kept, unchanged |
| Dashboard | `g9a-candidate` | built from this commit | Tested on the preview; not deployed |

**Protected refs, checked after each commit:**
- `patent-development` = `21b39c9`.
- `clouddecept-architecture-v1` resolves to `b53f75e`.

**Data checked after the API deploy:**
- `analysis_runs` = 10.
- `session_summaries` = 890, including the fc8fe4601601 row.
- No telemetry was written, deleted or rewritten.

## 2. Authentication (Priority 1)

**Design.** The backend owns accounts, sessions and audit in PostgreSQL. No outside provider is used.

- **Passwords:** scrypt (N=2^14, r=8, p=1) with a per-user salt. Accounts are created only with a CLI on the VM, which prompts for the password. There is no sign-up page.
- **Sessions:**
  - Stored server-side; the database holds only the SHA-256 of each token.
  - The browser gets an opaque cookie `cd_session`, flagged HttpOnly, Secure and SameSite=Strict.
  - A session ends after 30 minutes idle or 8 hours in total.
  - Logout revokes the session server-side.
- **Brute force:**
  - 5 failures lock the account for 15 minutes, and the lock survives restarts.
  - Logins are limited to 30 per minute across all accounts.
  - Unknown users take the same hashing time as real ones.
- **Roles:**
  - *viewer*: captured attacker passwords are always masked.
  - *admin*: can reveal them through `/api/credentials/reveal`. The backend re-checks the role, and every grant and denial is written to `dashboard_audit`.
- **Every page** is protected by middleware, which sends you to `/login?next=…`, with `&reason=expired` after expiry.
- **Every `/api` route** checks the session itself.
- **Proxy:** the open Next.js rewrites are replaced by one route with a method-and-path allow-list, containing only what the UI uses. These are no longer reachable from the browser:
  - collector ingest;
  - deception decide/apply;
  - analysis execute/orchestrate;
  - summary POST;
  - all DELETEs.
- POSTs must come from the same origin.
- **Secrets:**
  - The dashboard reaches the API with `DASHBOARD_SERVICE_TOKEN`. It was generated on the VM into `.env` (now mode 600) and was never printed or committed.
  - No secret is in the frontend bundle.
  - If the token is missing, both sides fail closed with 503.
- **SSH tunnel access is unchanged.** Ports stay bound to 127.0.0.1.
- Security headers: `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `no-referrer`.

**Security results.** These were measured against the preview stack: a throwaway PostgreSQL and API, plus a dashboard on 127.0.0.1:3001. Only the test accounts were used.

| Check | Result |
|---|---|
| Page without a session | 307 to `/login?next=…` |
| API route without a session | 401 |
| Off-site `next=` | ignored |
| Wrong password, or unknown user | same generic 401 |
| 6th wrong password | 423 locked; audit row written |
| Login or POST from another origin | 403 |
| Cookie flags | HttpOnly, Secure, SameSite=Strict, Path=/ |
| Collector ingest, deception apply, analysis execute, threat-intel service, `dashboard-auth/*` through the proxy | 404 |
| Path traversal | 404 |
| DELETE | 405 |
| Captured passwords in auth rows and stats | masked `•••••••• #tag` |
| Viewer reveal | 403, audited |
| Admin reveal | 200, audited |
| Logout, then reuse the cookie | 401 |
| Idle 31 min (row aged in the test DB) | page 307 `reason=expired`; API 401 |
| Absolute expiry passed | page 307 `reason=expired`; API 401 |
| Dashboard without a service token | 503 (fails closed) |
| Dashboard with a wrong token | API 403 |
| Upstream host down | 502 "could not be reached" |
| Upstream hangs | 504 "did not respond in time" |
| Token storage | 64-hex hashes only |
| Live API, `dashboard-auth/validate` without the token | 403 |

**Audit rows from the preview runs:**
- login: 17 successes, 2 failures;
- logout: 4;
- reveal: 2 granted, 2 denied;
- user created: 2.

## 3. Button-by-button audit (Priority 2)

See `docs/g9-button-inventory.md`. The raw JSON is in `docs/g9-evidence/`.

- **Crawled:** 1,071 interactive elements across 16 page or tab states, counting the sidebar and header on each.
- **Exercised:** 209 controls on 13 pages plus the sidebar. Each control is clicked on a freshly loaded page, and the test records:
  - URL change;
  - markup change;
  - page errors;
  - every `/api` call with its status.
- **Result:** 209 pass, 0 fail.
- **No visible change:** 45 controls. Each row has an explanation. They are mainly:
  - refresh buttons with unchanged data;
  - Reset with nothing set;
  - the active tab;
  - Settings fields that apply on Save;
  - Commands filters whose response came after the 1.2 s window. Their requests were verified separately.
- **Checked separately:**
  - The Commands CSV downloads: 300 data rows.
  - Every Threat intelligence severity filter shows the same empty state, because no indicators are stored.
- **Not clicked for real:**
  - "Analyse with AI" was answered by a mocked 503, so no chargeable call was made.
  - Sign-out and reveal are covered by the auth tests.
- **Defects found by the audit and fixed:**
  - The Authentication page had a client-side "Show passwords" toggle, now removed.
  - A failed explorer export now says nothing was downloaded.
  - A missing duration showed "NaNh NaNm".
  - A malformed IP showed "No sessions" instead of a validation error.
  - The Deception policy page said "N of 224,907 decisions".
  - `/adaptations` overflowed horizontally at 375 px.
  - **Commands export:** it silently exported only the 300 loaded rows. The button now reads "Export loaded rows (N)", and a note appears when the 300-row limit is reached.

## 4. Automated browser tests (Priority 3)

The suite is in `apps/dashboard/e2e` and uses Playwright 1.49.1 in Docker. It runs only against the preview, never production.

| Area | Tests |
|---|---|
| Auth | sign-in, wrong password, off-site `next`, revoked session mid-use, viewer masking, no client toggle, admin reveal and re-mask |
| Journeys A–F | A: source profile, then filter, then case, then back keeps the filter; B: high-value, then case, then timeline (B2: 50-command case complete); C: header search, then case; D: map country = explorer count; E: AI run history; F: filtered CSV export has exactly the total's rows |
| Edge | invalid IDs (400 / not-found), empty results, large source (paging, ≤500 rows), backend unavailable, slow backend, 504 timeout, failed export, missing fields |
| Responsive | every page at 375, 800 and 1440 px with no page-level overflow; drawer |
| Navigation | refresh and direct navigation on every page; every sidebar link |
| Buttons | the sweep in §3 |

**Final run: 79 of 80 passed.** The one failure is the large-source test, which took 21.5 s against a 20 s limit while two workers and the button sweep shared ClickHouse. Rerun alone, it passes in 8.2 s. It is a load-dependent timing problem, not a functional one (see §6).

**Unit tests:** 571/571 pass in Docker with no network and no API key, up from 526 at G8.

## 5. Deception outcomes (Priority 4)

See `docs/g9-deception-outcomes.md`. In short, **no adaptation has ever reached an attacker.**

- The stream processor writes to a Redis stream that nothing consumes. All 69 retained entries say `adaptation_applied: false`.
- The cloud-API mock adapts after it has already responded, and logs `adaptation_applied=True` regardless.
- DDE v1 `apply` defaults to dry-run. Its non-dry-run adapters report `environment_changed: true` without doing anything.

The dashboard claims no outcome. Nothing was applied during this investigation. **The fixes are proposals that need your decision.**

## 6. Performance and polish (Priority 5)

**Overview's newest-sessions query (G8 item 7)** takes 2.4–5 s under load.

- Each part costs about 0.5 s:
  - grouping 3.4 M session rows into 224,909 sessions;
  - the command and auth aggregates;
  - the analysis-run aggregate.
- I tried a "page first, then join" rewrite. It returned identical rows on 7 filter shapes but was slower, so it was **reverted**.
- **Options (your choice; neither changes what any metric means):**
  - **(a)** A per-session summary table maintained alongside ingestion. This is a schema addition, not a rewrite of telemetry.
  - **(b)** A 15–30 s server cache for the Overview query, showing its age.
- **Fixed:** an empty first page no longer runs a second full query. The empty-result page went from over 20 s (timed out) to 4 s.

**The other G8 items:**

| G8 item | G9 |
|---|---|
| 4. Unknown explorer parameters ignored | **Fixed**: 400 "unknown filter parameter(s)" (explorer and CSV) |
| 5. analysis-runs 200 for a non-existent session | **Fixed**: 404 |
| 6. MITRE technique sessions unordered | **Fixed**: most recent first; a query failure is 502, not `[]` |
| 8. All-caps labels (Analytics, Threat intelligence, Commands) | **Fixed**: sentence case (table headers unchanged) |
| 9. Tablet widths | **Tested**: every page at 800 px, with no overflow |
| 10. No header search on phones | Unchanged; the session-ID filter is the alternative |
| 11. fc8fe4601601 row | **Kept** (your decision) |

**Screenshots:** 18 "before" (live G8) and 18 "after" (G9 preview), each set covering 9 pages at desktop and phone widths. They are in `/home/ubuntu/cloud-decept-evidence/g9/{before,after}/` on the VM, outside the repository, because the full-page PNGs total 20 MB.

## 7. Remaining limitations

1. **The dashboard is not deployed**, pending your admin account (§8).
2. **Minor username enumeration:** after 5 failures, the 423 "locked" response reveals that an account exists.
3. **The global login limit is in memory.** It resets when the dashboard API restarts. The per-account lockout is persisted.
4. **MITRE technique sessions** are always empty. `commands.mitre_techniques` is empty in all 3,257,148 rows, and the G8 endpoint behaved the same. This is a data gap, not a dashboard bug.
5. **Threat intelligence** has no stored indicators.
6. **The Commands page** loads at most 300 events. This is now disclosed; it is not paged on the server.
7. **Query latency under load:** see §6. The inventory crawl also undercounts when run alongside the full suite, so the 1,071 figure comes from a run on its own.
8. **Deception:** see §5. Nothing reaches attackers, and the `apply` adapters overstate success.
9. **Playwright image:** 3.39 GB, not the 1.5–2 GB I estimated when asking.
10. **Browsers:** tests run on Chromium only.
11. **Phone header search:** still hidden below 640 px.

## 8. Next step: your admin account, then the dashboard

Deploying the G9 dashboard turns on the login. Until an account exists, nobody can sign in.

1. Create your account on the VM. It prompts for the password twice, and I never see it:
   `docker exec -it clouddecept-api python -m backend.api.dashboard_auth create-user --username <you> --role admin`
2. Then I deploy the dashboard:
   - tag `rollback-pre-g9` (keeping `rollback-pre-g8`);
   - deploy `g9-<commit>`;
   - verify the sign-in redirect, protected APIs and masking through the tunnel.
3. Rollback: retag `cloud-decept-dashboard:rollback-pre-g9` as `latest` and recreate the container. This brings back the G8 dashboard without login. The new API stays compatible with it.

Afterwards I'll remove the preview containers (`cd-g9-pg`, `cd-g9-api`, `cd-g9-dash`) and `/tmp/g9test`.

---

## 9. Follow-up: deception outcomes and Overview speed (commit `8b03615`)

**Your choices:** "truthful + recorded" deception (no live delivery) and a short, labelled cache for the Overview.

**Deception** (details in `docs/g9-deception-outcomes.md`):
- **Apply is truthful.** The three adapters with no implementation now return `CAPABILITY_NOT_EXECUTABLE` with `environment_changed: false`. They used to return `APPLIED` / `true` without doing anything.
- **Decisions and outcomes are recorded.** Every `decide` and `apply` call is appended to the new ClickHouse table `deception_actions`:
  - parameters that look like secrets are masked;
  - it is read through `GET /deception/actions` (exact `uniqExact` totals, no `FINAL`);
  - it feeds the case file and a new **Recorded decisions** section on the Deception policy page.
  - It currently has 0 rows. Recording started at this deployment, and nothing has called `decide` or `apply` since; the dashboard cannot call them.
- **Cloud-API mock logging is truthful.**
  - `describe-instances` logs what it actually sent, with `adaptation_applied=false` plus `adaptation_computed_not_delivered`.
  - `assume-role` sets `adaptation_applied` only when it really changed the response.
  - Attacker-visible responses are unchanged.
- **Correction to §5:** `assume-role` does deliver an adaptation (example AWS keys when the intent is credential hunting). No such request appears in the recorded data, so the statement "no adaptation has reached an attacker" holds for the recorded data only.

**Overview:**
- A new `GET /explorer/overview-recent?hours=` runs the same explorer query, with the window computed on the server.
- Results are cached for 15 s per window, and concurrent misses share one query. Degraded answers are never cached.
- The panel shows "as of N s ago" when the answer comes from the cache.
- **Measured on the preview:** about 1 s uncached, about 20 ms cached. The total (224,842 external sessions, all time) was identical to the uncached explorer.
- Other explorer queries are unchanged.

**Tests:**
- Unit tests: 590/590.
- Browser suite: 82/82, including new checks for the Recorded decisions section and for "Overview equals the explorer".
- **Not exercised live:** `decide` and `apply`. The preview API writes to production ClickHouse, so a test call would have added rows to `analysis_runs` and `deception_actions`. The recording path is covered by unit tests.

**Deployed images:**

| Service | Now `latest` | Rollback tag |
|---|---|---|
| API | `g9-8b03615` | `rollback-pre-g9b` (= `g9-ebfa108`) |
| Dashboard | `g9-8b03615` | `rollback-pre-g9b` (= `g9-5f46e71`); `rollback-pre-g9` and `rollback-pre-g8` kept |
| Cloud-API mock | `g9-8b03615` | `rollback-pre-g9b` (the 2026-09-01 image) |

- **The cloud-API mock** was redeployed. Its previous image matched the committed source exactly, so only the logging change shipped. Its public port 8080 is unchanged (it is a honeypot service).

**Data after deploy:**
- `analysis_runs` = 12. The two new rows are AI analyses run from your dashboard session at 08:37 and 08:47 UTC, not by me.
- `session_summaries` = 890, including the fc8fe4601601 row.
- `deception_actions` = 0.

**Still open (needs your decision):**
- No deception adapter changes anything.
- Making one real, or delivering the cloud-mock adaptation, changes what live attackers see.

---

## 10. Restricted ClickHouse account for the API (switched on 2026-12-09 12:52 UTC)

**Why:** the API used ClickHouse's `default` account, which can alter, delete, truncate or drop any table. The "append-only" records (`analysis_runs`, `deception_actions`) and the raw telemetry were protected only by the API code's discipline.

**What is prepared:**
- `scripts/clickhouse/create_api_user.sh` creates or updates `cd_api`, with exactly these rights:
  - `SELECT` on `clouddecept.*`;
  - `INSERT` on `analysis_runs` and `deception_actions`;
  - `CREATE DATABASE` and `CREATE TABLE` on `clouddecept.*`, needed for the API's startup `IF NOT EXISTS`.
- The script first revokes everything, so re-running it resets the account to exactly this set. It sends ClickHouse only the password's SHA-256 and prints no secret.
- In both compose files, `backend-api` now uses `${CLICKHOUSE_API_USER:-default}` and `${CLICKHOUSE_API_PASSWORD:-${CLICKHOUSE_PASSWORD}}`.
  - Until `.env` has those two values, nothing changes. This was verified: the resolved configuration is identical to before.
- `tests/test_g9_clickhouse_api_account.py` pins the exact grant set and the compose wiring. Unit tests: 599/599.

**Rehearsal** (`scripts/clickhouse/rehearse_api_user.sh`):
- **Setup:** a throwaway ClickHouse 24.8.14 using the production image and config files, a throwaway Postgres, and the production API image running as `cd_api`. Everything ran on an isolated network and was removed afterwards. Production was only read, to copy one recorded session.
- **Startup:** the API started and created its tables. All its queries ran as `cd_api`.
- **Endpoints:** health, explorer, Overview, case file, commands, analysis runs, stats, deception actions and `decide` all returned 200. `decide` wrote its row to `deception_actions`.
- **Refused:** all 27 forbidden statements got `ACCESS_DENIED`, with row counts unchanged and 0 mutations. They included:
  - `ALTER … DELETE/UPDATE`, lightweight `DELETE`, `DROP PARTITION`, `MODIFY TTL`, `DROP COLUMN`;
  - `TRUNCATE`, `DROP`, `DETACH`, `RENAME`, `OPTIMIZE`;
  - inserts into `sessions`, `commands` and `auth_attempts`;
  - `CREATE USER`, `GRANT`, `CREATE TABLE … AS SELECT`;
  - the `url()` and `file()` table functions, `KILL`, `SYSTEM`.
- **Secrets:** neither the password nor its hash appeared in ClickHouse's query log or in the script's output. A wrong password was refused.

**Still possible for `cd_api`:**
- Creating a new, empty table. It cannot put rows in it.
- Inserting misleading rows into the two record tables.

**Not covered:**
- The event collector and admin scripts keep using `default`.
- The API's Postgres account is unchanged.

**To switch on (needs approval):**
1. Back up `.env`.
2. Generate `CLICKHOUSE_API_PASSWORD` on the VM, straight into `.env`.
3. Run the script.
4. Restart `backend-api` only.
5. Verify with reads only.

**Rollback:** remove the two `.env` values and restart `backend-api`.

**Switched on at 2026-12-09 12:52 UTC:**
- `.env` was backed up to `/home/ubuntu/env.pre-g9c.bak` (mode 600), and the password was generated on the VM (48 hex characters, never printed).
- `cd_api` was created by the script. Only `backend-api` was restarted, on the same image `616d35ccac97`.
- **Verified with reads only:**
  - the API is healthy with 0 restarts and connects as `cd_api`;
  - it no longer holds the `default` password;
  - from 12:52:27 on, every query from the API has run as `cd_api` with 0 errors. The last `default` query (12:52:21) was the old container's health check.
- **Unchanged after the switch:**
  - Overview and explorer totals: 224,856;
  - `analysis_runs` 12, `deception_actions` 0, `session_summaries` 890;
  - the fc8fe4601601 row (md5 `76d9fa4a…`);
  - no new mutations.
- **Still working:** the case file, commands, analysis runs, stats and MITRE endpoints all return 200. The dashboard proxy still refuses requests without a session (401).
- **Rollback:** restore the backup, or delete the two `CLICKHOUSE_API_*` lines from `.env`, then restart `backend-api`.
