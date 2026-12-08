"""
Telemetry retention policy (decision 2026-12-08): the ClickHouse telemetry
tables must not carry a TTL. A 90-day TTL had been silently deleting
historical attacker telemetry (it would have removed 74% of unique commands
within a week). The live tables were altered with REMOVE TTL; these checks
keep fresh installs from reintroducing it via CREATE TABLE IF NOT EXISTS.
"""
import os
import re
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SOURCES = ["backend/collector/main.py", "backend/api/main.py"]
TABLES = ["sessions", "commands", "auth_attempts", "cloud_api_requests"]


def _create_blocks(text):
    """Map table name -> CREATE TABLE IF NOT EXISTS statement text."""
    blocks = {}
    for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+)(.*?)(?:\"\"\"|''')", text, re.S):
        blocks[m.group(1)] = m.group(0)
    return blocks


class TestTelemetryRetention(unittest.TestCase):

    def test_no_ttl_on_telemetry_tables(self):
        for rel in SOURCES:
            with open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as f:
                blocks = _create_blocks(f.read())
            for table in TABLES:
                with self.subTest(source=rel, table=table):
                    self.assertIn(table, blocks, f"CREATE TABLE for {table} not found in {rel}")
                    self.assertNotRegex(blocks[table], r"\bTTL\b")


if __name__ == "__main__":
    unittest.main()
