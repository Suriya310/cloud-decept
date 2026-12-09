# G9d: Why deception outcomes are only a preview

**Date:** 2026-12-09
**Method:** read-only. I traced the code and read the stored data: ClickHouse row counts and Redis `XLEN` / `XRANGE`. No deception endpoint was called, nothing was applied, and no stream was acknowledged, trimmed or modified.

## Summary

CloudDecept has three separate "deception" paths. **None of them changes what an attacker sees, and none keeps a durable record of a decision that was carried out.**

The dashboard's "Deception policy" page is a fourth, separate thing: a browser-side preview, already labelled as one in G3.

| Path | Implemented | Persisted | Reaches the attacker |
|---|---|---|---|
| 1. Adaptive engine `/adapt`, called by the stream processor | Yes: computes an adapted response | Redis stream `adaptive:actions` (bounded; **no consumer group reads it**) | **No** |
| 2. Adaptive engine `/adapt`, called by the cloud-API mock | One of 26 endpoints (`describe-instances`) | Event sent to the collector; the field is **not stored** in ClickHouse | **No**: the original response is returned before adaptation runs |
| 3. Backend DDE v1: `/deception/decide`, `/deception/apply` | Deterministic policy and an apply step | Only the orchestration step, as an `analysis_runs` row; decisions are kept **in process memory** only | **No**: the apply "adapters" do not perform any action |
| Dashboard "Deception policy" page | Browser-side policy table | Nothing | n/a (labelled "preview only") |

## Evidence

### 1. Stream processor → adaptive engine → `adaptive:actions`

- `services/stream-processor/src/processor.py:394` calls the adaptive engine for each processed session.
- It then publishes an `adaptation_applied` event to the Redis stream `adaptive:actions`.
- `XLEN adaptive:actions` = **69** (the stream is length-bounded, so older entries are gone).
- `XINFO GROUPS adaptive:actions` returns **no consumer groups**. Nothing in the repository reads the stream. Cowrie's config has `adaptive_engine_url`, but no Cowrie code in the image uses it.
- All 69 retained entries (2026-11-13 to 2026-12-09) have `"adaptation_applied": false` and `"strategy": "none"`.
- **Conclusion:** within the retained window the engine never produced an adaptation. Even if it had, nothing would have delivered it to a honeypot session.

### 2. Cloud-API mock

- In `services/cloud-api-mock/src/main.py`, only `/aws/ec2/describe-instances` calls `adapt_response`, out of 26 endpoints.
- It runs in a background task created **after** the handler has already decided to return the unmodified response, so the adapted content is never sent.
- The logged event hard-codes `adaptation_applied=True` whether or not anything was adapted.
- ClickHouse `cloud_api_requests` has no adaptation or intent columns, so that flag is dropped at ingest anyway.
- The table holds 574 rows for 49 distinct events (deduplicated with `uniqExact(event_id)`), the last on 2026-12-07.

### 3. Backend DDE v1 (`backend/api/deception_controller.py`)

- `decide` is a deterministic policy over validated analysis state. Only the orchestration step is persisted, as `analysis_runs` rows with endpoint `deception:decide`. One such row exists. The decision itself is returned, not stored.
- `apply` defaults to dry-run (`DECEPTION_DRY_RUN` is unset, so `"true"`), and dry-run returns `environment_changed: false`.
- **Defect:** with `dry_run=false`, the three "executable adapters" (`synthetic_credential_adapter`, `decoy_cloud_resource_adapter`, `latency_throttle_adapter`) perform no I/O. They return `status: APPLIED` and `environment_changed: true` with descriptive details. No credential is planted, no mock profile is switched, no latency is added, and there is no verification step.
- The idempotency and cooldown stores are module-level dictionaries, lost on restart.
- Since G9a these endpoints are not reachable from the dashboard (the proxy allow-list returns 404). They remain reachable on the API port from the VM itself.

## What this means for the dashboard

- The dashboard must not show any session as "deceived", "applied" or "environment changed". It does not:
  - G3 labelled the policy page a preview.
  - G9 corrected that page's scope line. It said "Showing N of 224,907 decisions"; it now says these are previews for a sample of recent sessions.
- There is no data a "deception outcomes" view could truthfully show today.

## What it would take (not done, needs your decision)

1. **Make `apply` honest:** when no adapter actually ran, return `CAPABILITY_NOT_EXECUTABLE` and `environment_changed: false` instead of `APPLIED` / `true`. This changes the behaviour of the research module (`deception_controller.py`), so I have not changed it without your approval.
2. **Make the cloud-mock adaptation real or remove it:** either await the adaptation and return the adapted response (with an intent-classification latency cost on that endpoint), or stop logging `adaptation_applied=True`.
3. **Persist decisions and outcomes:** an append-only `deception_actions` table with decision, fingerprint, adapter result, a verification probe, and who or what triggered it. Then a dashboard view of real outcomes.
4. **Live action:** any non-dry-run apply against the honeypot needs your explicit approval first, per the standing rule.
