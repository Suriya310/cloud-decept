"""Tests for the Cowrie log forwarder delivery guarantees (Finding E)."""

import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

REPO = Path(__file__).resolve().parents[1]
FORWARDER_PATH = REPO / "backend" / "log-forwarder" / "forwarder.py"


def load_forwarder():
    spec = importlib.util.spec_from_file_location("cd_log_forwarder", FORWARDER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fwd = load_forwarder()


class FakeGeo:
    def lookup(self, ip):
        return {"country": "", "asn": ""}

    def close(self):
        pass


def cmd_line(i, session="s1"):
    return json.dumps({
        "eventid": "cowrie.command.input",
        "session": session,
        "src_ip": "10.0.0.1",
        "input": f"echo {i}",
        "timestamp": "2026-12-08T10:00:00.000000Z",
    }) + "\n"


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._body = body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


def ok_for(n):
    return [{"success": True} for _ in range(n)]


class ForwarderTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.log = self.dir / "logs" / "cowrie.json"
        self.log.parent.mkdir()
        self.state = self.dir / "state" / "position.json"
        self.dlq = self.dir / "state" / "dead_letter.jsonl"
        self.log.write_text("")
        self.sent = []  # list of command strings in delivery order
        self._orig = (fwd.BATCH_SIZE, fwd.MAX_EVENT_ATTEMPTS, fwd.MAX_BUFFER_EVENTS, fwd.BATCH_TIMEOUT)
        fwd.BATCH_SIZE = 10
        fwd.BATCH_TIMEOUT = 0.0

    def tearDown(self):
        fwd.BATCH_SIZE, fwd.MAX_EVENT_ATTEMPTS, fwd.MAX_BUFFER_EVENTS, fwd.BATCH_TIMEOUT = self._orig
        self.tmp.cleanup()

    def run_(self, coro):
        return asyncio.run(coro)

    def make(self, responder=None):
        f = fwd.LogForwarder(str(self.log), str(self.state), str(self.dlq), geoip=FakeGeo())
        client = MagicMock()

        async def post(url, json=None, timeout=None):
            if responder is not None:
                r = responder(json)
            else:
                r = Resp(200, ok_for(len(json)))
            if isinstance(r, Exception):
                raise r
            if r.status_code == 200 and isinstance(r._body, list):
                for ev, res in zip(json, r._body):
                    if res.get("success"):
                        self.sent.append(ev["payload"]["command"])
            return r

        client.post = AsyncMock(side_effect=post)
        client.aclose = AsyncMock()
        f.client = client
        return f

    def append(self, text, path=None):
        with open(path or self.log, "a", encoding="utf-8") as fh:
            fh.write(text)

    def drive(self, f, steps=3):
        async def go():
            for _ in range(steps):
                f.next_flush_at = 0.0
                await f.step()
        self.run_(go())

    def saved(self):
        return json.loads(self.state.read_text())


class TestDelivery(ForwarderTestBase):
    def test_first_run_starts_at_end(self):
        self.append(cmd_line(0) + cmd_line(1))
        f = self.make()
        self.run_(f.initialize())
        self.append(cmd_line(2))
        self.drive(f)
        self.assertEqual(self.sent, ["echo 2"])
        self.assertEqual(self.saved()["offset"], self.log.stat().st_size)

    def test_rejected_events_are_retried_not_dropped(self):
        calls = {"n": 0}

        def responder(batch):
            calls["n"] += 1
            if calls["n"] == 1:
                return Resp(200, [{"success": True}, {"success": False, "error": "redis down"}, {"success": True}])
            return Resp(200, ok_for(len(batch)))

        f = self.make(responder)
        self.run_(f.initialize())
        self.append(cmd_line(0) + cmd_line(1) + cmd_line(2))
        self.drive(f, steps=1)
        self.assertEqual(self.sent, ["echo 0", "echo 2"])
        self.assertEqual(len(f.buffer), 1)
        self.assertEqual(f.buffer[0]["attempts"], 1)
        # committed position points at the rejected line, not past it
        line_len = len(cmd_line(0).encode())
        self.assertEqual(self.saved()["offset"], line_len)
        self.drive(f, steps=1)
        self.assertEqual(self.sent, ["echo 0", "echo 2", "echo 1"])
        self.assertEqual(f.buffer, [])
        self.assertEqual(self.saved()["offset"], self.log.stat().st_size)

    def test_dead_letter_after_max_attempts(self):
        fwd.MAX_EVENT_ATTEMPTS = 3

        def responder(batch):
            return Resp(200, [{"success": False, "error": "bad payload"} for _ in batch])

        f = self.make(responder)
        self.run_(f.initialize())
        self.append(cmd_line(0))
        self.drive(f, steps=3)
        self.assertEqual(f.buffer, [])
        lines = self.dlq.read_text().splitlines()
        self.assertEqual(len(lines), 1)
        rec = json.loads(lines[0])
        self.assertEqual(rec["attempts"], 3)
        self.assertEqual(rec["error"], "bad payload")
        self.assertEqual(rec["event"]["payload"]["command"], "echo 0")

    def test_dead_letter_write_failure_keeps_event(self):
        fwd.MAX_EVENT_ATTEMPTS = 1
        f = self.make(lambda b: Resp(200, [{"success": False, "error": "x"}]))
        f.dead_letter_path = self.dir / "missing-parent-is-a-file" / "dlq.jsonl"
        (self.dir / "missing-parent-is-a-file").write_text("not a dir")
        self.run_(f.initialize())
        self.append(cmd_line(0))
        self.drive(f, steps=2)
        self.assertEqual(len(f.buffer), 1)

    def test_http_error_keeps_batch_without_using_attempts(self):
        mode = {"fail": True}

        def responder(batch):
            if mode["fail"]:
                return Resp(503, None)
            return Resp(200, ok_for(len(batch)))

        f = self.make(responder)
        self.run_(f.initialize())
        self.append(cmd_line(0) + cmd_line(1))
        self.drive(f, steps=3)
        self.assertEqual(self.sent, [])
        self.assertEqual([e["attempts"] for e in f.buffer], [0, 0])
        mode["fail"] = False
        self.drive(f, steps=1)
        self.assertEqual(self.sent, ["echo 0", "echo 1"])

    def test_connection_error_keeps_batch(self):
        mode = {"fail": True}

        def responder(batch):
            if mode["fail"]:
                return ConnectionError("refused")
            return Resp(200, ok_for(len(batch)))

        f = self.make(responder)
        self.run_(f.initialize())
        self.append(cmd_line(0))
        self.drive(f, steps=2)
        self.assertEqual(len(f.buffer), 1)
        self.assertGreater(f.next_flush_at, 0)
        mode["fail"] = False
        self.drive(f, steps=1)
        self.assertEqual(self.sent, ["echo 0"])

    def test_result_count_mismatch_keeps_batch(self):
        f = self.make(lambda b: Resp(200, [{"success": True}]))
        self.run_(f.initialize())
        self.append(cmd_line(0) + cmd_line(1))
        self.drive(f, steps=1)
        self.assertEqual(len(f.buffer), 2)

    def test_backoff_blocks_unforced_flush(self):
        f = self.make(lambda b: Resp(500, None))
        self.run_(f.initialize())
        self.append(cmd_line(0))
        self.run_(f.step())
        self.assertGreater(f.next_flush_at, time.time())
        before = f.client.post.await_count
        self.run_(f.flush())
        self.assertEqual(f.client.post.await_count, before)

    def test_timer_flush_without_new_content(self):
        fwd.BATCH_TIMEOUT = 0.0
        mode = {"fail": True}
        f = self.make(lambda b: Resp(500, None) if mode["fail"] else Resp(200, ok_for(len(b))))
        self.run_(f.initialize())
        self.append(cmd_line(0))
        self.drive(f, steps=1)
        mode["fail"] = False
        # no new lines appended; retry must still happen
        self.drive(f, steps=1)
        self.assertEqual(self.sent, ["echo 0"])

    def test_batches_split_and_drain(self):
        fwd.BATCH_SIZE = 3
        f = self.make()
        self.run_(f.initialize())
        self.append("".join(cmd_line(i) for i in range(8)))
        self.drive(f, steps=1)
        self.assertEqual(self.sent, [f"echo {i}" for i in range(8)])


class TestReading(ForwarderTestBase):
    def test_partial_line_not_consumed(self):
        f = self.make()
        self.run_(f.initialize())
        full = cmd_line(0)
        self.append(full[:20])
        self.drive(f, steps=1)
        self.assertEqual(self.sent, [])
        self.assertEqual(self.saved()["offset"], 0)
        self.append(full[20:])
        self.drive(f, steps=1)
        self.assertEqual(self.sent, ["echo 0"])

    def test_rename_rotation_drains_old_file(self):
        f = self.make()
        self.run_(f.initialize())
        self.append(cmd_line(0))
        self.drive(f, steps=1)
        # written to old file after last read, then rotated (Cowrie DailyLogFile)
        self.append(cmd_line(1))
        rotated = self.log.with_name("cowrie.json.2026-12-08")
        os.rename(self.log, rotated)
        self.append(cmd_line(2))  # creates new cowrie.json
        self.drive(f, steps=2)
        self.assertEqual(self.sent, ["echo 0", "echo 1", "echo 2"])
        self.assertEqual(self.saved()["inode"], self.log.stat().st_ino)

    def test_truncation_resets_to_start(self):
        f = self.make()
        self.run_(f.initialize())
        self.append(cmd_line(0) + cmd_line(1))
        self.drive(f, steps=1)
        with open(self.log, "w") as fh:
            fh.write(cmd_line(9))
        self.drive(f, steps=1)
        self.assertEqual(self.sent, ["echo 0", "echo 1", "echo 9"])

    def test_invalid_json_line_skipped(self):
        f = self.make()
        self.run_(f.initialize())
        self.append("{not json\n" + cmd_line(1))
        self.drive(f, steps=1)
        self.assertEqual(self.sent, ["echo 1"])

    def test_backpressure_limits_buffer(self):
        fwd.MAX_BUFFER_EVENTS = 5
        f = self.make(lambda b: Resp(503, None))
        self.run_(f.initialize())
        self.append("".join(cmd_line(i) for i in range(12)))
        self.drive(f, steps=2)
        self.assertEqual(len(f.buffer), 5)
        # committed position is still the first undelivered line
        self.assertEqual(self.saved()["offset"], 0)


class TestRestart(ForwarderTestBase):
    def test_resume_from_saved_position(self):
        f = self.make()
        self.run_(f.initialize())
        self.append(cmd_line(0))
        self.drive(f, steps=1)
        self.run_(f.close())
        self.append(cmd_line(1) + cmd_line(2))  # written while stopped
        self.sent.clear()
        g = self.make()
        self.run_(g.initialize())
        self.drive(g, steps=1)
        self.assertEqual(self.sent, ["echo 1", "echo 2"])

    def test_undelivered_events_resent_after_restart(self):
        f = self.make(lambda b: Resp(503, None))
        self.run_(f.initialize())
        self.append(cmd_line(0) + cmd_line(1))
        self.drive(f, steps=1)
        self.run_(f.close())
        self.assertEqual(self.saved()["offset"], 0)
        g = self.make()
        self.run_(g.initialize())
        self.drive(g, steps=1)
        self.assertEqual(self.sent, ["echo 0", "echo 1"])

    def test_resume_after_rotation_while_stopped(self):
        f = self.make()
        self.run_(f.initialize())
        self.append(cmd_line(0))
        self.drive(f, steps=1)
        self.run_(f.close())
        self.append(cmd_line(1))
        os.rename(self.log, self.log.with_name("cowrie.json.2026-12-08"))
        self.append(cmd_line(2))
        self.sent.clear()
        g = self.make()
        self.run_(g.initialize())
        self.drive(g, steps=2)
        self.assertEqual(self.sent, ["echo 1", "echo 2"])

    def test_state_file_written_atomically(self):
        f = self.make()
        self.run_(f.initialize())
        self.assertTrue(self.state.exists())
        self.assertFalse(self.state.with_suffix(".json.tmp").exists())
        state = self.saved()
        self.assertEqual(state["inode"], self.log.stat().st_ino)

    def test_malformed_state_starts_at_end(self):
        self.state.parent.mkdir(parents=True, exist_ok=True)
        self.state.write_text("{garbage")
        self.append(cmd_line(0))
        f = self.make()
        self.run_(f.initialize())
        self.drive(f, steps=1)
        self.assertEqual(self.sent, [])

    def test_request_stop_ends_tail_loop(self):
        f = self.make()
        self.run_(f.initialize())

        async def go():
            task = asyncio.create_task(f.tail_log())
            await asyncio.sleep(0.05)
            f.request_stop()
            await asyncio.wait_for(task, timeout=2)

        self.run_(go())
        self.assertTrue(f.stopping)


if __name__ == "__main__":
    unittest.main()
