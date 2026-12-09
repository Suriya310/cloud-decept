# G9d: Deception outcomes — findings and fixes

**Date:** 2026-12-09

**Method:** the investigation was read-only. I traced the code and read the stored data: ClickHouse row counts and Redis `XLEN` / `XRANGE`. During it:
- no deception endpoint was called;
- nothing was applied;
- no stream was acknowledged, trimmed or modified.

The fixes are described in the last two sections. They change what is reported and recorded, not what attackers see.

## Summary

CloudDecept has three separate "deception" paths. **None of them has changed what an attacker sees in the recorded data.** Before G9, none kept a durable record of what was decided.

The dashboard's "Deception policy" page is a fourth, separate thing: a browser-side preview, labelled as one since G3.

| Path | Implemented | Persisted | Reaches the attacker |
|---|---|---|---|
| 1. Adaptive engine `/adapt`, called by the stream processor | Yes: computes an adapted response | Redis stream `adaptive:actions` (bounded; **no consumer group reads it**) | **No** |
| 2. Cloud-API mock | `describe-instances` calls `/adapt`; `assume-role` adapts inline | Event sent to the collector; the flag is **not stored** in ClickHouse | `describe-instances`: **no**, because the original response is returned before adaptation runs. `assume-role`: **yes** when the intent is `credential_hunting`, but no such request was ever recorded |
| 3. Backend DDE v1: `/deception/decide`, `/deception/apply` | Deterministic policy and an apply step | Before G9: only the orchestration step, in `analysis_runs`. **G9: every decision and outcome, in `deception_actions`** | **No**: no apply adapter performs any action |
| Dashboard "Deception policy" page | Browser-side policy table | Nothing | n/a (labelled "preview only") |

## Evidence

### 1. Stream processor → adaptive engine → `adaptive:actions`

- `services/stream-processor/src/processor.py:394` calls the adaptive engine for each processed session.
- It then publishes an `adaptation_applied` event to the Redis stream `adaptive:actions`.
- `XLEN adaptive:actions` = **69**. The stream is length-bounded, so older entries are gone.
- `XINFO GROUPS adaptive:actions` returns **no consumer groups**. Nothing in the repository reads the stream. Cowrie's config has `adaptive_engine_url`, but no Cowrie code in the image uses it.
- All 69 retained entries (2026-11-13 to 2026-12-09) have `"adaptation_applied": false` and `"strategy": "none"`.
- **Conclusion:** within the retained window the engine never produced an adaptation. Even if it had, nothing would have delivered it to a honeypot session.

### 2. Cloud-API mock (`services/cloud-api-mock/src/main.py`)

- **`/aws/ec2/describe-instances`:**
  - It calls `adapt_response` in a background task, *after* the handler has already chosen to return the unmodified response. The adapted content is never sent.
  - It nevertheless logged the adapted body with `adaptation_applied=True`.
- **`/aws/sts/assume-role`:**
  - When the intent is classified as `credential_hunting`, it swaps in AWS documentation example keys *before* returning. That adaptation is delivered.
  - It logged `adaptation_applied=True` on every call, adapted or not.
  - This path was found while making the fixes; the first version of this document missed it.
- **Recorded data:** ClickHouse `cloud_api_requests` holds 574 rows for **49 distinct events** (deduplicated with `uniqExact(event_id)`). **All 49 are `describe-instances`**, from 2026-09-14 to 2026-12-07. No `assume-role` request was ever recorded. The table has no adaptation or intent columns.

### 3. Backend DDE v1 (`backend/api/deception_controller.py`)

- **`decide`:** a deterministic policy over validated analysis state. Before G9, only the orchestration step was persisted, as an `analysis_runs` row (`deception:decide`; one exists). The decision itself was returned, not stored.
- **`apply`:** defaults to dry-run. `DECEPTION_DRY_RUN` is unset in the running API, so it is `"true"`, and dry-run returns `environment_changed: false`.
- **Defect (fixed in G9):** with `dry_run=false`, three "executable adapters" performed no I/O but returned `status: APPLIED` and `environment_changed: true`:
  - `synthetic_credential_adapter`;
  - `decoy_cloud_resource_adapter`;
  - `latency_throttle_adapter`.
- The idempotency and cooldown stores are module-level dictionaries, lost on restart.
- Since G9a, `decide` and `apply` are not reachable from the dashboard: the proxy allow-list returns 404. They remain reachable on the API port from the VM itself.

## What was done in G9 (approved scope: "truthful + recorded")

**Attackers see nothing different. No live deception was enabled.**

1. **`apply` reports the truth.**
   - The three adapters with no implementation return `CAPABILITY_NOT_EXECUTABLE`, with `environment_changed: false`, the reason, and the planned effect and parameters.
   - They are not registered as applied, so a repeat is not reported as a duplicate.
   - Dry-run behaviour is unchanged.
2. **Cloud-mock logging is truthful.**
   - `describe-instances` logs the response actually sent, with `adaptation_applied: false`, and adds `metadata.adaptation_computed_not_delivered`.
   - `assume-role` sets `adaptation_applied` only when it actually changed the response. The response itself is unchanged.
3. **Decisions and outcomes are persisted.** Every `decide` and `apply` call appends one row to the new ClickHouse table `deception_actions`.
   - **Contents:** decision status, capability, fingerprint, evidence and context hashes, outcome, `environment_changed`, and parameters with secret-like values masked.
   - **Behaviour:** append-only and best-effort; a storage failure never changes the API response.
   - **Read path:** `GET /deception/actions`, with exact totals via `uniqExact(event_id)`, `LIMIT 1 BY event_id`, and no `FINAL`.
   - **Where it shows:** the case file's deception state and the Deception policy page's **Recorded decisions** section.
   - **Start:** recording begins at deployment. Earlier calls cannot be reconstructed.

## Still open (needs your decision)

1. **Real adapters.** No adapter changes anything. Making one real, or delivering the `describe-instances` adaptation, changes what live attackers see, and needs your explicit approval.
2. **Verification.** `environment_changed` can only become true once an adapter can verify its own effect. No such probe exists.
3. **Stream processor.** It still publishes `adaptation_applied`-type events, all with `adaptation_applied: false`, to a Redis stream nobody consumes. They are harmless, so I left them unchanged.
