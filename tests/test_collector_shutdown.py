"""
Collector restart-duplicate regression tests.

Observed 2026-12-08: recreating the collector container duplicated the batch
that was in flight (50 auth + 25 session rows). Two causes:
  1. close() cancelled the consumer task immediately, which could land between
     the ClickHouse write and the XACK, leaving persisted messages pending;
  2. the consumer name came from the container hostname (its random ID), so the
     new container did not own the old PEL and XAUTOCLAIM re-processed it.
The fix drains the current batch before shutdown and uses a stable consumer
name (COLLECTOR_CONSUMER_NAME).
"""
import asyncio
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "fastapi.responses"]:
    sys.modules.setdefault(mod, MagicMock())
fastapi_mock = sys.modules.setdefault("fastapi", MagicMock())
fastapi_mock.FastAPI.return_value.get.side_effect = lambda *a, **kw: lambda f: f
fastapi_mock.FastAPI.return_value.post.side_effect = lambda *a, **kw: lambda f: f

from backend.collector import main as cm  # noqa: E402
from backend.collector.main import EventCollector  # noqa: E402
from backend.schemas.events import StreamNames  # noqa: E402

BATCH_IDS = ["1-0", "2-0", "3-0"]


def _make_collector(write_seconds: float):
    c = EventCollector()
    c.redis = AsyncMock()
    c.clickhouse_client = MagicMock()
    c.write_started = asyncio.Event()
    served = {"done": False}

    async def consume_events(stream, group, consumer, count=10, block_ms=5000):
        if stream == StreamNames.AUTH_EVENTS and not served["done"]:
            served["done"] = True
            events = [{"id": i, "stream": stream, "data": {"event_type": "auth"}} for i in BATCH_IDS]
            return events, list(BATCH_IDS)
        await asyncio.sleep(0.01)
        return [], []

    async def write(events):
        c.write_started.set()
        await asyncio.sleep(write_seconds)

    c.consume_events = AsyncMock(side_effect=consume_events)
    c._write_events_to_clickhouse = AsyncMock(side_effect=write)
    c._ack_messages_with_retry = AsyncMock(return_value=True)
    c._reclaim_orphaned_messages = AsyncMock()
    return c


class TestGracefulShutdown(unittest.IsolatedAsyncioTestCase):

    async def test_shutdown_mid_write_still_acks_the_batch(self):
        c = _make_collector(write_seconds=0.3)
        c.consumer_task = asyncio.create_task(c._consumer_loop())
        await asyncio.wait_for(c.write_started.wait(), timeout=5)

        await c.close(drain_timeout=5)

        c._ack_messages_with_retry.assert_awaited_once_with(StreamNames.AUTH_EVENTS, BATCH_IDS)
        self.assertTrue(c.consumer_task.done())
        self.assertFalse(c.consumer_task.cancelled())
        c.redis.close.assert_awaited()

    async def test_no_new_reads_or_autoclaim_after_shutdown_requested(self):
        c = _make_collector(write_seconds=0.3)
        c.consumer_task = asyncio.create_task(c._consumer_loop())
        await asyncio.wait_for(c.write_started.wait(), timeout=5)
        reads_before = c.consume_events.await_count

        await c.close(drain_timeout=5)

        self.assertEqual(c.consume_events.await_count, reads_before)
        # Startup cycle may run XAUTOCLAIM once; none after shutdown began.
        self.assertLessEqual(c._reclaim_orphaned_messages.await_count, 1)

    async def test_drain_timeout_falls_back_to_cancel_with_warning(self):
        c = _make_collector(write_seconds=30)
        c.consumer_task = asyncio.create_task(c._consumer_loop())
        await asyncio.wait_for(c.write_started.wait(), timeout=5)

        with self.assertLogs("event-collector", level="WARNING") as logs:
            await c.close(drain_timeout=0.2)

        # _consumer_loop catches CancelledError and returns, so the task ends "done".
        self.assertTrue(c.consumer_task.done())
        c._ack_messages_with_retry.assert_not_awaited()
        self.assertTrue(any("did not drain" in line for line in logs.output))

    async def test_close_without_consumer_task(self):
        c = EventCollector()
        c.redis = AsyncMock()
        await c.close(drain_timeout=0.1)
        c.redis.close.assert_awaited()

    def test_drain_timeout_env(self):
        with patch.dict(os.environ, {"COLLECTOR_SHUTDOWN_DRAIN_SEC": "12.5"}):
            self.assertEqual(cm.shutdown_drain_timeout(), 12.5)
        for bad in ("x", "0", "-1"):
            with self.subTest(bad=bad), patch.dict(os.environ, {"COLLECTOR_SHUTDOWN_DRAIN_SEC": bad}):
                self.assertEqual(cm.shutdown_drain_timeout(), cm.DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_SEC)


class TestStableConsumerName(unittest.TestCase):

    def test_env_name_wins(self):
        with patch.dict(os.environ, {"COLLECTOR_CONSUMER_NAME": "clickhouse-writer-event-collector"}):
            self.assertEqual(cm.collector_consumer_name(), "clickhouse-writer-event-collector")

    def test_hostname_fallback(self):
        env = {k: v for k, v in os.environ.items() if k != "COLLECTOR_CONSUMER_NAME"}
        with patch.dict(os.environ, env, clear=True), \
                patch.object(cm.socket, "gethostname", return_value="abc123"):
            self.assertEqual(cm.collector_consumer_name(), "clickhouse-writer-abc123")


if __name__ == "__main__":
    unittest.main()
