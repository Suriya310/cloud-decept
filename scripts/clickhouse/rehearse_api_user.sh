#!/bin/sh
# G9c rehearsal: throwaway ClickHouse (prod image + prod config files, tmpfs), throwaway
# Postgres, and the real API image running as cd_api, on an --internal network.
# Production is only READ (one session's rows copied out). Everything is removed at the end.
set -u
cd /home/ubuntu/cloud-decept
R=/tmp/g9c; NET=cd-g9c-net; SID=69e2fe40b922
cleanup() { docker rm -f cd-g9c-ch cd-g9c-pg cd-g9c-api >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; rm -rf $R; }
cleanup; mkdir -p $R; chmod 700 $R
openssl rand -hex 16 > $R/chpw; openssl rand -hex 16 > $R/pgpw; openssl rand -hex 20 > $R/apipw
printf 'CLICKHOUSE_API_USER=cd_api\nCLICKHOUSE_API_PASSWORD=%s\n' "$(cat $R/apipw)" > $R/env; chmod 600 $R/*
CHIMG=$(docker inspect -f '{{.Config.Image}}' clouddecept-clickhouse)
PGIMG=$(docker inspect -f '{{.Config.Image}}' clouddecept-postgres)
docker network create --internal $NET >/dev/null

docker run -d --name cd-g9c-ch --network $NET --tmpfs /var/lib/clickhouse --tmpfs /var/log/clickhouse-server \
  -e CLICKHOUSE_DB=clouddecept -e CLICKHOUSE_USER=default -e CLICKHOUSE_PASSWORD="$(cat $R/chpw)" \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  -v $PWD/configs/clickhouse/config.xml:/etc/clickhouse-server/config.xml:ro \
  -v $PWD/configs/clickhouse/users.xml:/etc/clickhouse-server/users.xml:ro $CHIMG >/dev/null
docker run -d --name cd-g9c-pg --network $NET --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_USER=g9c -e POSTGRES_DB=g9c -e POSTGRES_PASSWORD="$(cat $R/pgpw)" $PGIMG >/dev/null
adm() { docker exec -i cd-g9c-ch sh -c 'clickhouse-client --user default --password "$CLICKHOUSE_PASSWORD" -d clouddecept "$@"' sh "$@"; }
api_sql() { docker exec -e P="$(cat $R/apipw)" cd-g9c-ch sh -c 'clickhouse-client --user cd_api --password "$P" -d clouddecept -q "$1"' sh "$1" 2>&1 </dev/null; }
for i in $(seq 1 60); do adm -q "SELECT 1" >/dev/null 2>&1 && break; sleep 1; done
echo "throwaway ClickHouse: $(adm -q 'SELECT version()')"

echo "== 1. grant script (run twice: idempotent)"
CH_CONTAINER=cd-g9c-ch ENV_FILE=$R/env sh scripts/clickhouse/create_api_user.sh > $R/g1 2>&1; echo "first run exit=$?"
CH_CONTAINER=cd-g9c-ch ENV_FILE=$R/env sh scripts/clickhouse/create_api_user.sh > $R/g2 2>&1; echo "second run exit=$?"
cat $R/g2; cmp -s $R/g1 $R/g2 && echo "same grants after re-run: yes" || echo "same grants after re-run: NO"
echo "wrong password refused: $(docker exec -i cd-g9c-ch clickhouse-client --user cd_api --password wrong-password -q 'SELECT 1' 2>&1 | grep -oE 'Code: [0-9]+' | head -1)"

echo "== 2. real API image starts as cd_api (creates its tables via IF NOT EXISTS)"
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' clouddecept-api \
  | grep -vE '^(POSTGRES_|DASHBOARD_|GEMINI_|OPENAI_|ANTHROPIC_|CLICKHOUSE_(HOST|USER|PASSWORD)=|PATH=|HOME=)' | grep . > $R/api.env
{ echo CLICKHOUSE_HOST=cd-g9c-ch; echo CLICKHOUSE_USER=cd_api; echo "CLICKHOUSE_PASSWORD=$(cat $R/apipw)"
  echo POSTGRES_HOST=cd-g9c-pg; echo POSTGRES_USER=g9c; echo POSTGRES_DB=g9c; echo "POSTGRES_PASSWORD=$(cat $R/pgpw)"
  echo GEMINI_API_KEY=; echo "DASHBOARD_SERVICE_TOKEN=$(openssl rand -hex 16)"; } >> $R/api.env; chmod 600 $R/api.env
for i in $(seq 1 30); do docker exec cd-g9c-pg pg_isready -U g9c >/dev/null 2>&1 && break; sleep 1; done
docker run -d --name cd-g9c-api --network $NET --env-file $R/api.env cloud-decept-backend-api:latest >/dev/null
ok=0; for i in $(seq 1 60); do docker exec cd-g9c-api curl -sf localhost:8004/health >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done
echo "API healthy: $ok"; docker logs cd-g9c-api 2>&1 | grep -E "ClickHouse: All tables verified|Traceback|ACCESS_DENIED|Code: 497" | head -5
echo "tables: $(adm -q "SELECT arrayStringConcat(groupArray(name), ',') FROM system.tables WHERE database='clouddecept'")"

echo "== 3. copy one recorded session from production (read-only SELECT)"
for t in sessions commands auth_attempts; do
  docker exec clouddecept-clickhouse sh -c "clickhouse-client --user default --password \"\$CLICKHOUSE_PASSWORD\" -q \"SELECT * FROM clouddecept.$t WHERE session_id='$SID' FORMAT Native\"" \
    | adm -q "INSERT INTO clouddecept.$t FORMAT Native"
  echo "  $t rows: $(adm -q "SELECT count() FROM clouddecept.$t")"
done

echo "== 4. API endpoints as cd_api"
g() { docker exec cd-g9c-api curl -s -o /dev/null -w "%{http_code}" "localhost:8004$1"; }
for p in /health "/explorer/sessions?limit=5" "/explorer/overview-recent?hours=87600" /deception/actions \
         "/sessions/$SID/case-file" "/sessions/$SID/commands" "/sessions/$SID/analysis-runs" "/stats?hours=87600"; do echo "  GET $p -> $(g "$p")"; done
echo "  POST decide -> $(docker exec cd-g9c-api curl -s -o /dev/null -w '%{http_code}' -X POST localhost:8004/sessions/$SID/deception/decide)"
echo "  deception_actions rows after decide: $(adm -q 'SELECT count() FROM deception_actions')"
echo "  GET /deception/actions total: $(docker exec cd-g9c-api curl -s localhost:8004/deception/actions | python3 -c 'import json,sys;print(json.load(sys.stdin)["total"])' 2>/dev/null || echo '?')"
echo "  API queries ran as: $(adm -q "SYSTEM FLUSH LOGS; SELECT arrayStringConcat(groupUniqArray(user), ',') FROM system.query_log WHERE client_name LIKE '%clickhouse-connect%' OR http_user_agent LIKE '%clickhouse-connect%'" --multiquery)"

echo "== 5. allowed for cd_api"
for q in "SELECT count() FROM clouddecept.sessions" \
         "INSERT INTO clouddecept.analysis_runs (run_id, session_id) VALUES ('rehearsal-1','rehearsal')" \
         "INSERT INTO clouddecept.deception_actions (event_id, session_id) VALUES ('rehearsal-1','rehearsal')" \
         "CREATE TABLE IF NOT EXISTS clouddecept.deception_actions (x UInt8) ENGINE=Memory"; do
  out=$(api_sql "$q"); c=$(echo "$out" | grep -oE 'Code: [0-9]+' | head -1); echo "  ${c:-OK}  $q" | cut -c1-120; done
before=$(adm -q "SELECT (SELECT count() FROM deception_actions), (SELECT count() FROM analysis_runs), (SELECT count() FROM sessions), (SELECT count() FROM commands)")

echo "== 6. must be refused for cd_api (expect Code: 497 ACCESS_DENIED)"
pass=0; fail=0
while IFS= read -r q; do
  [ -z "$q" ] && continue
  out=$(api_sql "$q"); c=$(echo "$out" | grep -oE 'Code: [0-9]+' | head -1)
  if [ "$c" = "Code: 497" ]; then pass=$((pass+1)); r=REFUSED; else fail=$((fail+1)); r="NOT REFUSED (${c:-OK})"; fi
  echo "  $r  $q" | cut -c1-130
done <<'EOF'
ALTER TABLE clouddecept.deception_actions DELETE WHERE 1
ALTER TABLE clouddecept.deception_actions UPDATE dry_run = 1 WHERE 1
DELETE FROM clouddecept.deception_actions WHERE 1
ALTER TABLE clouddecept.deception_actions DROP PARTITION 202612
ALTER TABLE clouddecept.deception_actions MODIFY TTL toDateTime(recorded_at) + INTERVAL 1 DAY
ALTER TABLE clouddecept.deception_actions DROP COLUMN reason_codes
TRUNCATE TABLE clouddecept.deception_actions
DROP TABLE clouddecept.deception_actions
DETACH TABLE clouddecept.deception_actions
RENAME TABLE clouddecept.deception_actions TO clouddecept.da_moved
OPTIMIZE TABLE clouddecept.deception_actions FINAL DEDUPLICATE
ALTER TABLE clouddecept.analysis_runs DELETE WHERE 1
TRUNCATE TABLE clouddecept.analysis_runs
ALTER TABLE clouddecept.sessions DELETE WHERE 1
ALTER TABLE clouddecept.commands UPDATE command = '' WHERE 1
DROP TABLE clouddecept.commands
INSERT INTO clouddecept.commands (session_id) VALUES ('forged')
INSERT INTO clouddecept.sessions (session_id) VALUES ('forged')
INSERT INTO clouddecept.auth_attempts (session_id) VALUES ('forged')
DROP DATABASE clouddecept
CREATE USER g9c_evil IDENTIFIED WITH no_password
GRANT ALL ON *.* TO cd_api
CREATE TABLE clouddecept.copy_da ENGINE = MergeTree ORDER BY tuple() AS SELECT * FROM clouddecept.deception_actions
SELECT * FROM url('http://127.0.0.1:1/x', CSV, 'a String')
SELECT * FROM file('x.csv', CSV, 'a String')
KILL QUERY WHERE 1
SYSTEM FLUSH LOGS
EOF
after=$(adm -q "SELECT (SELECT count() FROM deception_actions), (SELECT count() FROM analysis_runs), (SELECT count() FROM sessions), (SELECT count() FROM commands)")
echo "refused: $pass, not refused: $fail"
echo "row counts (deception_actions, analysis_runs, sessions, commands) before=[$before] after=[$after] unchanged=$([ "$before" = "$after" ] && echo yes || echo NO)"
echo "mutations created: $(adm -q 'SELECT count() FROM system.mutations')"

echo "== 7. secret handling"
adm --multiquery -q "SYSTEM FLUSH LOGS" >/dev/null
hash=$(printf %s "$(cat $R/apipw)" | sha256sum | cut -d' ' -f1)
echo "  hash visible in query_log: $(adm -q "SELECT count() FROM system.query_log WHERE position(query, '$hash') > 0" | tr -d '\n') (0 = hidden)"
echo "  plaintext visible in query_log: $(adm -q "SELECT count() FROM system.query_log WHERE position(query, '$(cat $R/apipw)') > 0")"
echo "  plaintext in script output: $(grep -c "$(cat $R/apipw)" $R/g1 $R/g2 | awk -F: '{s+=$2} END {print s}')"

cleanup
echo "cleanup: $(docker ps -a --format '{{.Names}}' | grep -c g9c) containers, network $(docker network ls --format '{{.Name}}' | grep -c cd-g9c-net), dir $([ -e $R ] && echo present || echo removed)"
