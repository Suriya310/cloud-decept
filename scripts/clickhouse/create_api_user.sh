#!/bin/sh
# Create or update the restricted ClickHouse account used by backend-api (G9).
#
# The account can read clouddecept.*, append to the two record tables (analysis_runs,
# deception_actions) and run the API's startup "CREATE ... IF NOT EXISTS" statements.
# It has no ALTER (UPDATE/DELETE/DROP PARTITION), DROP, TRUNCATE, OPTIMIZE, KILL or
# access-management rights, so it cannot change or remove any existing row.
#
# Usage, on the host, from the repository root:
#   sh scripts/clickhouse/create_api_user.sh
# Reads CLICKHOUSE_API_USER (default cd_api) and CLICKHOUSE_API_PASSWORD from ./.env
# (override with ENV_FILE=...; the ClickHouse container with CH_CONTAINER=...).
# Only the password's SHA-256 is sent to ClickHouse. Nothing secret is printed.
# Safe to re-run: it resets the password hash and the grants to exactly the set below.
set -eu

CONTAINER="${CH_CONTAINER:-clouddecept-clickhouse}"
ENV_FILE="${ENV_FILE:-.env}"
[ -r "$ENV_FILE" ] || { echo "cannot read $ENV_FILE" >&2; exit 1; }

env_value() { grep -E "^$1=" "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true; }

API_USER="$(env_value CLICKHOUSE_API_USER)"
API_USER="${API_USER:-cd_api}"
case "$API_USER" in
  ""|*[!a-z0-9_]*) echo "CLICKHOUSE_API_USER must match [a-z0-9_]+" >&2; exit 1 ;;
  default) echo "refusing to change the default account" >&2; exit 1 ;;
esac

API_PW="$(env_value CLICKHOUSE_API_PASSWORD)"
if [ "${#API_PW}" -lt 24 ]; then
  echo "CLICKHOUSE_API_PASSWORD is missing or shorter than 24 characters in $ENV_FILE" >&2
  exit 1
fi
HASH="$(printf %s "$API_PW" | sha256sum | cut -d' ' -f1)"
unset API_PW

grants_sql() {
  sed -e "s/@USER@/$API_USER/g" -e "s/@HASH@/$HASH/g" <<'SQL'
-- BEGIN GRANTS (the exact set is checked by tests/test_g9_clickhouse_api_account.py)
CREATE USER IF NOT EXISTS @USER@ IDENTIFIED WITH sha256_hash BY '@HASH@' DEFAULT DATABASE clouddecept;
ALTER USER @USER@ IDENTIFIED WITH sha256_hash BY '@HASH@' DEFAULT DATABASE clouddecept;
REVOKE ALL ON *.* FROM @USER@;
GRANT SELECT ON clouddecept.* TO @USER@;
GRANT INSERT ON clouddecept.analysis_runs TO @USER@;
GRANT INSERT ON clouddecept.deception_actions TO @USER@;
GRANT CREATE DATABASE, CREATE TABLE ON clouddecept.* TO @USER@;
-- END GRANTS
SQL
}

# The admin password is expanded inside the ClickHouse container from its own environment.
grants_sql | docker exec -i "$CONTAINER" sh -c \
  'clickhouse-client --user "${CLICKHOUSE_USER:-default}" --password "$CLICKHOUSE_PASSWORD" --multiquery'

echo "Grants now held by $API_USER:"
echo "SHOW GRANTS FOR $API_USER" | docker exec -i "$CONTAINER" sh -c \
  'clickhouse-client --user "${CLICKHOUSE_USER:-default}" --password "$CLICKHOUSE_PASSWORD"'
