#!/bin/sh
# G10 rehearsal: live credential honeytokens, end to end, on an --internal throwaway network.
# Throwaway ClickHouse (prod image+config, tmpfs, cd_api), Postgres, the API candidate, the
# Cowrie candidate with the switch ON and another with it OFF, a stand-in "cloud-api-mock"
# that only prints the x-session-id header, and real SSH logins from a client container.
# Production is not touched. Everything is removed at the end.
set -u
cd /home/ubuntu/cloud-decept
R=/tmp/g10r; NET=cd-g10-net
COWRIE=cloud-decept-cowrie-ssh:g10-candidate; API=cloud-decept-backend-api:g10-candidate
cleanup() { docker rm -f cd-g10-ch cd-g10-pg cd-g10-api cd-g10-cowrie cd-g10-cowrie-off cd-g10-mock >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; rm -rf $R; }
cleanup; mkdir -p $R; chmod 700 $R
for n in chpw pgpw apipw secret token; do openssl rand -hex 24 > $R/$n; done
printf 'CLICKHOUSE_API_USER=cd_api\nCLICKHOUSE_API_PASSWORD=%s\n' "$(cat $R/apipw)" > $R/env; chmod 600 $R/*
docker network create --internal $NET >/dev/null
adm() { docker exec -i cd-g10-ch sh -c 'clickhouse-client --user default --password "$CLICKHOUSE_PASSWORD" -d clouddecept "$@"' sh "$@"; }
mask() { sed -E 's/(aws_secret_access_key = ).{36}(.{4})/\1****\2/'; }

docker run -d --name cd-g10-ch --network $NET --tmpfs /var/lib/clickhouse --tmpfs /var/log/clickhouse-server \
  -e CLICKHOUSE_DB=clouddecept -e CLICKHOUSE_USER=default -e CLICKHOUSE_PASSWORD="$(cat $R/chpw)" -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  -v $PWD/configs/clickhouse/config.xml:/etc/clickhouse-server/config.xml:ro -v $PWD/configs/clickhouse/users.xml:/etc/clickhouse-server/users.xml:ro \
  $(docker inspect -f '{{.Config.Image}}' clouddecept-clickhouse) >/dev/null
docker run -d --name cd-g10-pg --network $NET --tmpfs /var/lib/postgresql/data -e POSTGRES_USER=g10 -e POSTGRES_DB=g10 \
  -e POSTGRES_PASSWORD="$(cat $R/pgpw)" $(docker inspect -f '{{.Config.Image}}' clouddecept-postgres) >/dev/null
for i in $(seq 1 60); do adm -q "SELECT 1" >/dev/null 2>&1 && break; sleep 1; done
CH_CONTAINER=cd-g10-ch ENV_FILE=$R/env sh scripts/clickhouse/create_api_user.sh >/dev/null 2>&1 && echo "cd_api created in throwaway ClickHouse"

docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' clouddecept-api \
  | grep -vE '^(POSTGRES_|DASHBOARD_|DECEPTION_|GEMINI_|OPENAI_|ANTHROPIC_|CLICKHOUSE_(HOST|USER|PASSWORD)=|PATH=|HOME=)' | grep . > $R/api.env
{ echo CLICKHOUSE_HOST=cd-g10-ch; echo CLICKHOUSE_USER=cd_api; echo "CLICKHOUSE_PASSWORD=$(cat $R/apipw)"
  echo POSTGRES_HOST=cd-g10-pg; echo POSTGRES_USER=g10; echo POSTGRES_DB=g10; echo "POSTGRES_PASSWORD=$(cat $R/pgpw)"
  echo GEMINI_API_KEY=; echo "DECEPTION_LIVE_TOKEN=$(cat $R/token)"; } >> $R/api.env; chmod 600 $R/api.env
for i in $(seq 1 30); do docker exec cd-g10-pg pg_isready -U g10 >/dev/null 2>&1 && break; sleep 1; done
docker run -d --name cd-g10-api --network $NET --network-alias backend-api --env-file $R/api.env $API >/dev/null

# Stand-in cloud mock: prints the x-session-id header of each request, answers {}.
docker run -d --name cd-g10-mock --network $NET --network-alias cloud-api-mock --entrypoint python3 $COWRIE -u -c '
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def _r(self):
        print("MOCK x-session-id=" + str(self.headers.get("x-session-id")), flush=True)
        b = b"{}"; self.send_response(200); self.send_header("Content-Type","application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    do_GET = do_POST = _r
    def log_message(self, *a): pass
http.server.HTTPServer(("0.0.0.0", 8080), H).serve_forever()' >/dev/null

docker run -d --name cd-g10-cowrie --network $NET -e COWRIE_CONFIG=/cowrie/etc/cowrie.cfg -e CD_HONEYTOKENS=on \
  -e CD_HONEYTOKEN_SECRET="$(cat $R/secret)" -e CD_DECEPTION_TOKEN="$(cat $R/token)" -e CD_DECEPTION_API_URL=http://backend-api:8004 $COWRIE >/dev/null
docker run -d --name cd-g10-cowrie-off --network $NET -e COWRIE_CONFIG=/cowrie/etc/cowrie.cfg $COWRIE >/dev/null
ok=0; for i in $(seq 1 60); do docker exec cd-g10-api curl -sf localhost:8004/health >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done; echo "API healthy: $ok"
sleep 8
for c in cd-g10-cowrie cd-g10-cowrie-off; do echo "$c: $(docker logs $c 2>&1 | grep -oE 'honeytokens: (ON|off)[^"]*' | head -1) | errors: $(docker logs $c 2>&1 | grep -ciE 'traceback|Failed to import')"; done

ssh_run() {  # host, command
  docker run --rm --network $NET --entrypoint sh $COWRIE -c '
    printf "#!/bin/sh\necho root\n" > /tmp/ap; chmod +x /tmp/ap
    SSH_ASKPASS=/tmp/ap SSH_ASKPASS_REQUIRE=force DISPLAY=x setsid ssh -p 2222 -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o PubkeyAuthentication=no root@"$0" "$1" </dev/null' "$1" "$2" 2>&1
}
echo "== S1 (switch on): list, read twice, read config"
ssh_run cd-g10-cowrie 'ls -la ~/.aws; cat ~/.aws/credentials; cat /root/.aws/credentials; cat ~/.aws/config' | mask | tee $R/s1
echo "== S2 (switch on): another session reads the file"
ssh_run cd-g10-cowrie 'cat ~/.aws/credentials' | mask | tee $R/s2
echo "== S3 (switch on): overwrites the file first, then reads it"
ssh_run cd-g10-cowrie 'echo my own content > ~/.aws/credentials; cat ~/.aws/credentials'
echo "== S4 (switch on): aws command -> session header at the mock"
ssh_run cd-g10-cowrie 'aws ec2 describe-instances' >/dev/null
echo "== S5 (switch OFF)"
ssh_run cd-g10-cowrie-off 'ls -la ~/.aws; cat ~/.aws/credentials; ls -a /root'
sleep 6

echo "== checks"
K1=$(grep -oE 'AKIA[A-Z2-7]{16}' $R/s1 | head -1); K2=$(grep -oE 'AKIA[A-Z2-7]{16}' $R/s2 | head -1)
echo "S1 key reads identical within session: $(grep -oE 'AKIA[A-Z2-7]{16}' $R/s1 | sort -u | wc -l) distinct key(s); S1 vs S2 differ: $([ "$K1" != "$K2" ] && echo yes || echo NO)"
docker exec cd-g10-cowrie sh -c 'cat /cowrie/var/log/cowrie/cowrie.json' > $R/cj
SESS=$(python3 - "$R/cj" <<'PY'
import json,sys
for l in open(sys.argv[1]):
    e=json.loads(l)
    if e.get("eventid")=="cowrie.deception.honeytoken": print(e["session"], e["access_key_id"], e["path"], e["fingerprint"])
PY
)
echo "honeytoken events in Cowrie log (session key path fingerprint):"; echo "$SESS" | sed 's/^/  /'
echo "derived keys match the sessions (recomputed with the secret):"
echo "$SESS" | while read s k p f; do
  exp=$(docker exec -e S="$(cat $R/secret)" cd-g10-cowrie python3 -c "import os; from cowrie.commands import honeytoken_core as c; print(c.derive(os.environ['S'].encode(), '$s')[0])")
  echo "  $s: $([ "$exp" = "$k" ] && echo match || echo MISMATCH)"
done
echo "mock saw session headers: $(docker logs cd-g10-mock 2>&1 | grep -oE 'x-session-id=[^ ]+' | sort -u | tr '\n' ' ')"
echo "S4 session in Cowrie log: $(python3 - "$R/cj" <<'PY'
import json,sys
for l in open(sys.argv[1]):
    e=json.loads(l)
    if e.get("eventid")=="cowrie.command.input" and "aws ec2" in e.get("input",""): print(e["session"])
PY
)"
echo "ClickHouse deception_actions (as stored by the API via cd_api):"
adm -q "SELECT session_id, endpoint, application_status, environment_changed, JSONExtractString(action_parameters,'path'), JSONExtractString(action_parameters,'access_key_id') FROM deception_actions ORDER BY recorded_at" | sed 's/^/  /'
echo "rows=$(adm -q 'SELECT count() FROM deception_actions') unique=$(adm -q 'SELECT uniqExact(event_id) FROM deception_actions')"

# Reuse: a later session types S1's key.
S1=$(echo "$SESS" | awk -v k="$K1" '$2==k{print $1; exit}')
adm -q "INSERT INTO commands (event_id, session_id, timestamp, command) VALUES ('g10-reuse-1', 'aaaabbbbcccc', now(), 'export AWS_ACCESS_KEY_ID=$K1')" 2>&1 | head -2
docker exec cd-g10-api curl -s 'localhost:8004/deception/actions?limit=10' > $R/actions
python3 - "$R/actions" "$S1" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print(f"API: total={d['total']} live_delivery_count={d['live_delivery_count']} environment_changed_count={d['environment_changed_count']} reuse_unavailable={d['reuse_unavailable']}")
for i in d["items"]:
    print(f"  {i['session_id']} {i['application_status']} reuse={i.get('reuse')}")
PY
adm -q "INSERT INTO sessions (session_id, start_time) VALUES ('$S1', now() - 60)" 2>&1 | head -2
echo "case file S1 HTTP: $(docker exec cd-g10-api curl -s -o /dev/null -w '%{http_code}' "localhost:8004/sessions/$S1/case-file")"
echo "case file S1 adaptive_deception: $(docker exec cd-g10-api curl -s "localhost:8004/sessions/$S1/case-file" | python3 -c 'import json,sys; a=json.load(sys.stdin).get("adaptive_deception",{}); print(a.get("state"), "|", a.get("reason"))' 2>&1 | cut -c1-220)"

echo "== secret handling"
SECS=$(grep -oE 'aws_secret_access_key = .*' $R/s1 | head -1)  # masked copy only; fetch the real one again for searching
REAL=$(ssh_run cd-g10-cowrie 'cat ~/.aws/credentials' | grep -oE 'aws_secret_access_key = .{40}' | cut -c25-)
sleep 3
echo "secret part found in: cowrie log=$(docker exec cd-g10-cowrie sh -c 'cat /cowrie/var/log/cowrie/cowrie.json' | grep -cF "$REAL") api log=$(docker logs cd-g10-api 2>&1 | grep -cF "$REAL") clickhouse rows=$(adm -q "SELECT count() FROM deception_actions WHERE position(action_parameters, '$REAL')>0 OR position(application_details, '$REAL')>0")"
echo "honeytoken secret (CD_HONEYTOKEN_SECRET) in API container env: $(docker exec cd-g10-api printenv | grep -c CD_HONEYTOKEN_SECRET)"
echo "wrong token is refused: $(docker exec cd-g10-api curl -s -o /dev/null -w '%{http_code}' -X POST -H 'X-CD-Deception-Token: wrong' -d '{}' localhost:8004/internal/deception/live-deliveries)"
echo "API errors: $(docker logs cd-g10-api 2>&1 | grep -ciE 'traceback|not stored')  Cowrie errors: $(docker logs cd-g10-cowrie 2>&1 | grep -ciE 'traceback|not stored by the API')"

cleanup
echo "cleanup: $(docker ps -a --format '{{.Names}}' | grep -c cd-g10) containers, network $(docker network ls --format '{{.Name}}' | grep -c cd-g10-net), dir $([ -e $R ] && echo present || echo removed)"
