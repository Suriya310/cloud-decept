# G10: live credential honeytokens

## What changed

Until G9, deception in CloudDecept was decided and recorded, but nothing changed what an attacker saw.
- No `decide`/`apply` adapter performs a change, and decisions come only after an AI analysis, usually after the attacker has left.
- The one real adaptation, fake keys from the cloud mock's `assume-role`, cannot reach SSH attackers: the honeypot's `aws` command answers `assume-role` itself.
- The honeypot's `aws` command sent the session ID `unknown`, so no cloud-mock request could be tied to an SSH session.

G10 adds one real, in-session deception: **credential honeytokens in the SSH honeypot**.

| | |
|---|---|
| **What the attacker sees** | `/root/.aws/` with `config` and `credentials`. Reading `credentials` (cat, head, grep, base64, SFTP, …) returns AWS-style keys **unique to that session**. |
| **What the keys are** | Derived by HMAC-SHA256 from the session ID and `CD_HONEYTOKEN_SECRET`, which exists only on the VM. They were never issued by AWS, so they are valid nowhere and grant no access. The same session always gets the same keys. |
| **What is recorded** | The first read per session and path, recorded twice. First, a `cowrie.deception.honeytoken` event in the honeypot's JSON log, which is durable. Second, a POST to the API, which stores a `deception_actions` row: endpoint `live:cowrie`, status `DELIVERED`, `environment_changed = 1`. |
| **What is never recorded** | The secret part of the key. Only the key ID and a 12-character SHA-256 fingerprint of the secret are recorded. The API never holds `CD_HONEYTOKEN_SECRET`. |
| **Reuse** | `/deception/actions` lists every later session whose typed commands contain a delivered key ID, and the dashboard shows it. This is the only reuse this deployment can see: use against real AWS is rejected by AWS and never reaches us. |
| **Respecting the attacker's own writes** | If a session overwrites the file, it reads back its own content and nothing is recorded. |
| **Switch** | `CD_HONEYTOKENS=on` plus a secret of at least 32 characters. Otherwise the module adds nothing and patches nothing. Toggling it needs a honeypot restart. |

**Also fixed:** the honeypot's `aws` command now sends the real session ID to the cloud mock.

## Not changed

- **The engine (`decide`/`apply`):** its adapters still change nothing.
- **The cloud mock's responses.**
- **The telemetry pipeline:** the forwarder ignores the new event type, and the collector and Redis streams are untouched.
- **What the honeypot serves while the switch is off:** identical to before. The only difference is the `aws` session-ID fix.

## Internal delivery endpoint

`POST /internal/deception/live-deliveries`:
- **Authentication:** requires `X-CD-Deception-Token` to equal `DECEPTION_LIVE_TOKEN`, which must be at least 32 characters. Anything else gets 404.
- **Validation:** the payload is strictly checked, and its size is limited to 4 KiB.
- **Retries:** it answers 503 when storage fails, and the honeypot retries 4 times.
- **Not exposed:** it is not in the dashboard proxy allow-list.

Rows are written by `cd_api` (insert-only). Reads deduplicate by `event_id`, which is stable per session and path, so retries never double-count.

## Image

- **Production image:** the honeypot image is the running image plus a thin layer. That layer adds `honeytoken_core.py`, `cd_honeytoken.py` and the updated `aws.py`, and registers the module. Every installed package stays byte-identical to production (same `pip freeze`).
- **Why not a full rebuild:** a full rebuild of `configs/cowrie/cowrie/Dockerfile` would pull six newer patch-level dependencies, including pyOpenSSL. That Dockerfile is updated and stays correct for a future planned rebuild.

## Rehearsal

`scripts/deception/rehearse_honeytokens.sh` runs on an isolated network:
- throwaway ClickHouse with `cd_api`, Postgres and the API candidate;
- the honeypot candidate with the switch on, and another with it off;
- a stand-in cloud mock;
- real SSH logins.

**Results:**
- **Keys:** each session got unique keys that match a recomputation from the secret. Re-reads in one session gave the same keys.
- **Overwrites:** a session that overwrote the file read back its own content.
- **Off switch:** the honeypot has no `/root/.aws`.
- **Recording:** exactly one row per delivery was stored through `cd_api`.
- **Reuse and case file:** a later session that typed a key was flagged as reuse, and the case file reports the delivery.
- **Session link:** the mock received the real session ID.
- **Secrets:** the secret part appeared in no log or row, and a wrong token got 404.
