"""
Stream processor runtime fixes (pre-redeploy, 2026-12-08):
  1. AI_PROCESSOR_* compose variables are applied (they were silently ignored,
     so the consumer name was random on every start and orphaned its PEL).
  2. At-most-once ack policy: every attempted message is acknowledged; failures
     are logged. Previously an all-failed batch stayed pending forever and a
     mixed batch acknowledged its failures silently.
  3. Own-PEL recovery (id "0") on the first poll of each stream, and a graceful
     drain on shutdown.
"""
import asyncio
import os
import sys
import types
import unittest
from unittest.mock import AsyncMock, MagicMock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SP_DIR = os.path.join(REPO_ROOT, "services", "stream-processor")
for path in (REPO_ROOT, SP_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

for mod in ["httpx", "redis", "redis.asyncio"]:
    sys.modules.setdefault(mod, MagicMock())

if "pydantic_settings" not in sys.modules:
    try:
        import pydantic_settings  # noqa: F401
    except ImportError:
        mock_ps = MagicMock()

        class MockBaseSettings:
            consumer_group = "stream-processor-group"
            consumer_name = "stream-processor-test"
            redis_url = "redis://localhost:6379"

        mock_ps.BaseSettings = MockBaseSettings
        sys.modules["pydantic_settings"] = mock_ps

from src import processor as proc_module  # noqa: E402
from src.config import apply_env_aliases  # noqa: E402
from src.processor import EventProcessor  # noqa: E402
from src.redis_client import RedisClient  # noqa: E402

STREAM = "honeypot:commands"


def _msgs(*ids):
    return [(i, {"event_type": "command", "payload": {"session_id": "s1"}}) for i in ids]


def _processor():
    rc = MagicMock()
    rc.read_batch = AsyncMock(return_value=[])
    rc.ack = AsyncMock(return_value=0)
    p = EventProcessor(redis_client=rc, ai_clients=MagicMock(), session_manager=MagicMock())
    p._running = True
    p._pending_recovered.add(STREAM)  # most tests exercise the steady state
    return p, rc


class TestEnvAliases(unittest.TestCase):

    def _target(self):
        return types.SimpleNamespace(
            consumer_name=None, consumer_group="ai_processor", from_id="$",
            batch_size=10, enabled=True,
        )

    def test_compose_variables_are_applied(self):
        t = self._target()
        applied = apply_env_aliases(t, {
            "AI_PROCESSOR_CONSUMER_NAME": "stream-processor-1",
            "AI_PROCESSOR_BATCH_SIZE": "25",
            "AI_PROCESSOR_ENABLED": "false",
            "AI_PROCESSOR_FROM": "$",
        })
        self.assertEqual(t.consumer_name, "stream-processor-1")
        self.assertEqual(t.batch_size, 25)
        self.assertIs(t.enabled, False)
        self.assertEqual(applied["consumer_name"], "stream-processor-1")

    def test_explicit_unprefixed_variable_wins(self):
        t = self._target()
        apply_env_aliases(t, {"AI_PROCESSOR_CONSUMER_NAME": "a", "consumer_name": "b"})
        self.assertIsNone(t.consumer_name)  # left for pydantic, which read "b"

    def test_invalid_int_is_ignored(self):
        t = self._target()
        apply_env_aliases(t, {"AI_PROCESSOR_BATCH_SIZE": "lots"})
        self.assertEqual(t.batch_size, 10)

    def test_empty_values_are_ignored(self):
        t = self._target()
        self.assertEqual(apply_env_aliases(t, {"AI_PROCESSOR_CONSUMER_NAME": ""}), {})


class TestAckPolicy(unittest.IsolatedAsyncioTestCase):

    async def test_all_failed_batch_is_still_acked(self):
        p, rc = _processor()
        rc.read_batch.return_value = _msgs("1-0", "2-0", "3-0")
        p._process_event = AsyncMock(side_effect=RuntimeError("engine down"))
        with self.assertLogs(proc_module.logger, level="WARNING") as logs:
            await p._process_stream(STREAM, "commands")
        rc.ack.assert_awaited_once_with(STREAM, ["1-0", "2-0", "3-0"])
        self.assertTrue(any("3/3 events" in line for line in logs.output))

    async def test_mixed_batch_acks_all_and_reports_failures(self):
        p, rc = _processor()
        rc.read_batch.return_value = _msgs("1-0", "2-0")
        p._process_event = AsyncMock(side_effect=[None, RuntimeError("bad")])
        with self.assertLogs(proc_module.logger, level="WARNING") as logs:
            await p._process_stream(STREAM, "commands")
        rc.ack.assert_awaited_once_with(STREAM, ["1-0", "2-0"])
        self.assertTrue(any("1/2 events" in line for line in logs.output))

    async def test_successful_batch_acks_all(self):
        p, rc = _processor()
        rc.read_batch.return_value = _msgs("1-0", "2-0")
        p._process_event = AsyncMock()
        await p._process_stream(STREAM, "commands")
        rc.ack.assert_awaited_once_with(STREAM, ["1-0", "2-0"])

    async def test_empty_payload_is_acked_without_processing(self):
        p, rc = _processor()
        rc.read_batch.return_value = [("9-0", {})]
        p._process_event = AsyncMock()
        await p._process_stream(STREAM, "commands")
        p._process_event.assert_not_awaited()
        rc.ack.assert_awaited_once_with(STREAM, ["9-0"])


class TestOwnPendingRecovery(unittest.IsolatedAsyncioTestCase):

    async def test_first_poll_reads_own_pending_then_switches_to_new(self):
        p, rc = _processor()
        p._pending_recovered.clear()
        p._process_event = AsyncMock()
        rc.read_batch.side_effect = [_msgs("5-0"), [], _msgs("6-0")]

        await p._process_stream(STREAM, "commands")  # recovers pending 5-0
        await p._process_stream(STREAM, "commands")  # own PEL now empty
        await p._process_stream(STREAM, "commands")  # new messages

        start_ids = [c.kwargs["start_id"] for c in rc.read_batch.await_args_list]
        self.assertEqual(start_ids, ["0", "0", ">"])
        self.assertEqual([c.args[1] for c in rc.ack.await_args_list], [["5-0"], ["6-0"]])


class TestGracefulShutdown(unittest.IsolatedAsyncioTestCase):

    async def test_shutdown_mid_batch_acks_only_attempted(self):
        p, rc = _processor()
        rc.read_batch.return_value = _msgs("1-0", "2-0", "3-0")

        async def first_then_stop(*args):
            p._running = False

        p._process_event = AsyncMock(side_effect=first_then_stop)
        await p._process_stream(STREAM, "commands")
        rc.ack.assert_awaited_once_with(STREAM, ["1-0"])  # 2-0 and 3-0 stay pending

    async def test_stop_waits_for_event_in_progress(self):
        p, rc = _processor()
        started = asyncio.Event()

        async def slow_event(*args):
            started.set()
            await asyncio.sleep(0.3)

        rc.read_batch = AsyncMock(
            side_effect=lambda *a, **k: _msgs("1-0") if not started.is_set() else []
        )
        p._process_event = AsyncMock(side_effect=slow_event)
        p._running = False
        p._task = asyncio.create_task(p.start())
        await asyncio.wait_for(started.wait(), timeout=5)

        await p.stop(drain_timeout=5)

        self.assertTrue(p._task.done())
        self.assertFalse(p._task.cancelled())
        # The event in progress finished and was acknowledged (on whichever
        # stream the loop polled first).
        self.assertIn(["1-0"], [c.args[1] for c in rc.ack.await_args_list])

    async def test_stop_falls_back_to_cancel_after_timeout(self):
        p, rc = _processor()
        started = asyncio.Event()

        async def stuck_event(*args):
            started.set()
            await asyncio.sleep(30)

        rc.read_batch = AsyncMock(return_value=_msgs("1-0"))
        p._process_event = AsyncMock(side_effect=stuck_event)
        p._running = False
        p._task = asyncio.create_task(p.start())
        await asyncio.wait_for(started.wait(), timeout=5)

        with self.assertLogs(proc_module.logger, level="WARNING") as logs:
            await p.stop(drain_timeout=0.2)

        self.assertTrue(p._task.done())
        rc.ack.assert_not_awaited()
        self.assertTrue(any("did not drain" in line for line in logs.output))

    async def test_stop_without_task_returns(self):
        p, _ = _processor()
        await p.stop(drain_timeout=0.1)


class TestReadBatch(unittest.IsolatedAsyncioTestCase):

    async def test_pending_read_does_not_block_and_trimmed_entries_are_returned_empty(self):
        client = RedisClient()
        client.redis = AsyncMock()
        client.redis.xreadgroup.return_value = [
            (STREAM, [("1-0", None), ("2-0", {"data": '{"event_type": "command"}'})])
        ]
        result = await client.read_batch(STREAM, count=5, start_id="0")
        self.assertEqual(result, [("1-0", {}), ("2-0", {"event_type": "command"})])
        args, kwargs = client.redis.xreadgroup.call_args
        self.assertEqual(args[2], {STREAM: "0"})
        self.assertIsNone(kwargs["block"])

    async def test_new_read_blocks(self):
        client = RedisClient()
        client.redis = AsyncMock()
        client.redis.xreadgroup.return_value = []
        await client.read_batch(STREAM, count=5, block_ms=1234)
        args, kwargs = client.redis.xreadgroup.call_args
        self.assertEqual(args[2], {STREAM: ">"})
        self.assertEqual(kwargs["block"], 1234)


if __name__ == "__main__":
    unittest.main()
