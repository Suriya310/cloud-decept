"""G9: backend-api uses a restricted ClickHouse account that cannot change existing rows.

These tests pin the grant script to an exact set of rights, so widening it is a deliberate
change that fails here first, and check the compose fallback keeps old deployments working.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "clickhouse", "create_api_user.sh")
COMPOSE_FILES = ["docker-compose.yml", "docker-compose.oracle.yml"]

EXPECTED_GRANTS = [
    "GRANT SELECT ON clouddecept.* TO @USER@",
    "GRANT INSERT ON clouddecept.analysis_runs TO @USER@",
    "GRANT INSERT ON clouddecept.deception_actions TO @USER@",
    "GRANT CREATE DATABASE, CREATE TABLE ON clouddecept.* TO @USER@",
]
FORBIDDEN = re.compile(
    r"\b(ALTER\s+(TABLE|UPDATE|DELETE)|ALL\s+ON|DROP|TRUNCATE|OPTIMIZE|KILL|SYSTEM|"
    r"ACCESS\s+MANAGEMENT|WITH\s+GRANT\s+OPTION|INTROSPECTION|SOURCES|CREATE\s+(USER|ROLE|VIEW|FUNCTION|DICTIONARY))\b",
    re.I,
)


def _grant_block():
    text = open(SCRIPT, encoding="utf-8").read()
    m = re.search(r"-- BEGIN GRANTS[^\n]*\n(.*?)-- END GRANTS", text, re.S)
    assert m, "grant block markers missing"
    return [s.strip() for s in m.group(1).split(";") if s.strip()]


class ApiAccountGrantScript(unittest.TestCase):
    def test_grants_are_exactly_the_expected_set(self):
        grants = [s for s in _grant_block() if s.upper().startswith("GRANT")]
        self.assertEqual(grants, EXPECTED_GRANTS)

    def test_all_previous_rights_are_revoked_before_granting(self):
        stmts = _grant_block()
        revoke = stmts.index("REVOKE ALL ON *.* FROM @USER@")
        first_grant = min(i for i, s in enumerate(stmts) if s.upper().startswith("GRANT"))
        self.assertLess(revoke, first_grant)

    def test_no_destructive_or_admin_right_is_granted(self):
        for s in _grant_block():
            if s.upper().startswith(("GRANT", "CREATE USER", "ALTER USER")):
                body = re.sub(r"^(CREATE|ALTER) USER\b", "", s, flags=re.I)
                body = body.replace("CREATE DATABASE", "").replace("CREATE TABLE", "")
                self.assertIsNone(FORBIDDEN.search(body), s)

    def test_only_a_password_hash_reaches_clickhouse(self):
        for s in _grant_block():
            if "IDENTIFIED" in s:
                self.assertIn("IDENTIFIED WITH sha256_hash BY '@HASH@'", s)
        text = open(SCRIPT, encoding="utf-8").read()
        self.assertIn("unset API_PW", text)
        self.assertNotRegex(text, r"echo[^\n]*\$(API_PW|HASH)")

    def test_script_refuses_the_default_account(self):
        text = open(SCRIPT, encoding="utf-8").read()
        self.assertRegex(text, r"default\)\s*echo \"refusing")


class ComposeUsesTheApiAccount(unittest.TestCase):
    def _api_block(self, name):
        text = open(os.path.join(ROOT, name), encoding="utf-8").read()
        m = re.search(r"\n  backend-api:\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", text, re.S)
        self.assertIsNotNone(m, f"backend-api service missing in {name}")
        return m.group(1)

    def test_backend_api_uses_api_account_with_fallback(self):
        for name in COMPOSE_FILES:
            block = self._api_block(name)
            self.assertIn("CLICKHOUSE_USER=${CLICKHOUSE_API_USER:-default}", block, name)
            self.assertIn("CLICKHOUSE_PASSWORD=${CLICKHOUSE_API_PASSWORD:-${CLICKHOUSE_PASSWORD}}", block, name)

    def test_collector_still_uses_default(self):
        # The collector writes the raw telemetry and keeps the default account.
        for name in COMPOSE_FILES:
            text = open(os.path.join(ROOT, name), encoding="utf-8").read()
            m = re.search(r"\n  event-collector:\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", text, re.S)
            self.assertIn("CLICKHOUSE_USER=default", m.group(1), name)


if __name__ == "__main__":
    unittest.main()
