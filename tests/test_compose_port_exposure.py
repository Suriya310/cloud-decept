"""Only the honeypot surface may be published on public interfaces.

2026-12-08 audit: the dashboard (3000) was public with no authentication and its
Next.js rewrites forwarded /api/backend, /api/collector, /api/intent,
/api/adaptive and /api/threat-intel to internal services. Anyone reaching port
3000 could call Gemini, apply deception actions, ingest forged telemetry or run
ALTER TABLE UPDATE on historical sessions via /api/collector/update-session.

Internal services and the dashboard are bound to 127.0.0.1 (dashboard reached by
SSH tunnel). Compose merges `ports` across files, so both files must agree.
"""
import os
import re
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
COMPOSE_FILES = ("docker-compose.yml", "docker-compose.oracle.yml")

# Deliberately public deception surface: Cowrie SSH/Telnet and the decoy cloud API.
PUBLIC_ALLOWLIST = {
    ("cowrie-ssh", "2222"),
    ("cowrie-ssh", "2323"),
    ("cloud-api-mock", "8080"),
}
LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


def published_ports(path):
    """Return [(service, host_ip or '', host_port, raw)] from a compose file's services."""
    out, service, in_services, in_ports = [], None, False, False
    with open(os.path.join(REPO, path), encoding="utf-8") as f:
        for line in f:
            if re.match(r"^services:\s*$", line):
                in_services = True
                continue
            if in_services and re.match(r"^\S", line):
                in_services = False
            if not in_services:
                continue
            m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line)
            if m:
                service, in_ports = m.group(1), False
                continue
            if re.match(r"^    ports:\s*$", line):
                in_ports = True
                continue
            if in_ports:
                m = re.match(r"^      -\s*[\"']?([^\"'#\s]+)[\"']?", line)
                if m:
                    raw = m.group(1)
                    parts = raw.rsplit(":", 2)
                    host_ip = parts[0] if len(parts) == 3 else ""
                    host_port = parts[-2] if len(parts) >= 2 else parts[0]
                    out.append((service, host_ip, host_port, raw))
                    continue
                if not re.match(r"^\s*$", line):
                    in_ports = False
    return out


class TestComposePortExposure(unittest.TestCase):
    def test_parser_finds_ports(self):
        for path in COMPOSE_FILES:
            ports = published_ports(path)
            self.assertTrue(any(s == "cowrie-ssh" for s, *_ in ports), path)
            self.assertTrue(any(s == "backend-api" for s, *_ in ports), path)

    def test_only_honeypot_is_public(self):
        for path in COMPOSE_FILES:
            for service, host_ip, host_port, raw in published_ports(path):
                if (service, host_port) in PUBLIC_ALLOWLIST:
                    continue
                self.assertIn(host_ip, LOOPBACK,
                              f"{path}: {service} publishes {raw} on all interfaces")

    def test_dashboard_and_api_are_loopback(self):
        for path in COMPOSE_FILES:
            bound = {(s, p): ip for s, ip, p, _ in published_ports(path)}
            self.assertEqual(bound.get(("dashboard", "3000")), "127.0.0.1", path)
            self.assertEqual(bound.get(("backend-api", "8004")), "127.0.0.1", path)
            self.assertEqual(bound.get(("event-collector", "8000")), "127.0.0.1", path)

    def test_files_agree(self):
        """Compose appends port lists across files; a public entry in either file stays public."""
        base = {(s, p): ip for s, ip, p, _ in published_ports("docker-compose.yml")}
        over = {(s, p): ip for s, ip, p, _ in published_ports("docker-compose.oracle.yml")}
        for key in set(base) & set(over):
            self.assertEqual(base[key], over[key], f"{key} bound differently in the two files")


if __name__ == "__main__":
    unittest.main()
