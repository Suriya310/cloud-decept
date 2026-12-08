"""
Finding A regression tests: bounded Redis Streams, NOGROUP self-healing, and
XACK return-count surfacing for the event collector and the stream processor.

Context: Redis ran with maxmemory-policy allkeys-lru and unbounded streams, so it
evicted whole stream keys (and their consumer groups / PEL). The collector then
logged NOGROUP forever and persisted nothing. The remediation is:
  1. every XADD is capped with approximate MAXLEN,
  2. a consumer that hits NOGROUP recreates its group instead of spinning,
  3. XACK counts lower than the number of IDs sent are logged.
"""
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SP_DIR = os.path.join(REPO_ROOT, "services", "stream-processor")
for path in (REPO_ROOT, SP_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "fastapi.responses"]:
    sys.modules.setdefault(mod, MagicMock())
fastapi_mock = sys.modules.setdefault("fastapi", MagicMock())
fastapi_mock.FastAPI.return_value.get.side_effect = lambda *a, **kw: lambda f: f
fastapi_mock.FastAPI.return_value.post.side_effect = lambda *a, **kw: lambda f: f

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

from backend.collector import main as collector_main  # noqa: E402
from backend.collector.main import EventCollector, stream_maxlen  # noqa: E402
from backend.schemas.events import (  # noqa: E402
    AuthEvent,
    CommandEvent,
    ConsumerGroups,
    SessionStartEvent,
    StreamNames,
)
from src import redis_client as sp_redis_module  # noqa: E402
from src.config import settings as sp_settings  # noqa: E402
from src.redis_client import RedisClient  # noqa: E402


class NoGroupError(Exception):
    """Stand-in for redis.ResponseError carrying a NOGROUP message."""


NOGROUP_MSG = (
    "NOGROUP No such key 'honeypot:commands' or consumer group 'event_collector' "
    "in XREADGROUP with GROUP option"
)


class TestCollectorStreamMaxlen(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.collector = EventCollector()
        self.collector.redis = AsyncMock()
        self.collector.redis.xadd.return_value = "1-0"

    async def _publish(self, event):
        await self.collector.publish_event(event)
        return self.collector.redis.xadd.call_args

    async def test_every_xadd_is_bounded_with_approximate_maxlen(self):
        cases = [
            (CommandEvent(session_id="s1", attacker_ip="10.0.0.1", command="whoami"),
             StreamNames.COMMAND_EVENTS, 100_000),
            (AuthEvent(session_id="s1", attacker_ip="10.0.0.1", username="u",
                       password="p", success=False),
             StreamNames.AUTH_EVENTS, 300_000),
            (SessionStartEvent(session_id="s1", attacker_ip="10.0.0.1", client_ip="10.0.0.1"),
             StreamNames.SESSION_EVENTS, 300_000),
        ]
        for event, stream, cap in cases:
            with self.subTest(stream=stream):
                call = await self._publish(event)
                self.assertEqual(call.args[0], stream)
                self.assertEqual(call.kwargs.get("maxlen"), cap)
                self.assertIs(call.kwargs.get("approximate"), True)

    def test_caps_exceed_observed_backlog(self):
        # Backlog observed on 2026-12-08: sessions 70,795 / auth 29,225 / commands 286.
        # Trimming must never reach entries a lagging consumer still needs.
        self.assertGreater(stream_maxlen(StreamNames.SESSION_EVENTS), 70_795 * 2)
        self.assertGreater(stream_maxlen(StreamNames.AUTH_EVENTS), 29_225 * 2)
        self.assertGreater(stream_maxlen(StreamNames.COMMAND_EVENTS), 286 * 2)

    def test_env_override_and_invalid_override(self):
        with patch.dict(os.environ, {"REDIS_STREAM_MAXLEN_SESSIONS": "500000"}):
            self.assertEqual(stream_maxlen(StreamNames.SESSION_EVENTS), 500_000)
        for bad in ("abc", "0", "-5"):
            with self.subTest(bad=bad), patch.dict(os.environ, {"REDIS_STREAM_MAXLEN_AUTH": bad}):
                self.assertEqual(stream_maxlen(StreamNames.AUTH_EVENTS), 300_000)

    def test_unknown_stream_uses_default(self):
        self.assertEqual(stream_maxlen("honeypot:unknown"), collector_main.DEFAULT_STREAM_MAXLEN)


class TestCollectorNoGroupRecovery(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.collector = EventCollector()
        self.collector.redis = AsyncMock()

    async def test_nogroup_recreates_group_from_zero_and_returns_empty(self):
        self.collector.redis.xreadgroup.side_effect = NoGroupError(NOGROUP_MSG)
        events, ids = await self.collector.consume_events(
            StreamNames.COMMAND_EVENTS, ConsumerGroups.EVENT_COLLECTOR, "c1"
        )
        self.assertEqual((events, ids), ([], []))
        self.collector.redis.xgroup_create.assert_awaited_once_with(
            StreamNames.COMMAND_EVENTS, ConsumerGroups.EVENT_COLLECTOR, id="0", mkstream=True
        )

    async def test_nogroup_warning_is_rate_limited(self):
        self.collector.redis.xreadgroup.side_effect = NoGroupError(NOGROUP_MSG)
        with self.assertLogs("event-collector", level="WARNING") as logs:
            for _ in range(5):
                await self.collector.consume_events(
                    StreamNames.COMMAND_EVENTS, ConsumerGroups.EVENT_COLLECTOR, "c1"
                )
        nogroup_lines = [line for line in logs.output if "NOGROUP" in line]
        self.assertEqual(len(nogroup_lines), 1)
        self.assertEqual(self.collector.redis.xgroup_create.await_count, 5)

    async def test_busygroup_during_recovery_is_not_an_error(self):
        self.collector.redis.xreadgroup.side_effect = NoGroupError(NOGROUP_MSG)
        self.collector.redis.xgroup_create.side_effect = Exception("BUSYGROUP exists")
        with self.assertLogs("event-collector", level="WARNING") as logs:
            result = await self.collector.consume_events(
                StreamNames.COMMAND_EVENTS, ConsumerGroups.EVENT_COLLECTOR, "c1"
            )
        self.assertEqual(result, ([], []))
        self.assertTrue(any("already present" in line for line in logs.output))

    async def test_non_redis_errors_still_propagate_to_consumer_loop_backoff(self):
        self.collector.redis.xreadgroup.side_effect = ConnectionError("redis down")
        with self.assertRaises(ConnectionError):
            await self.collector.consume_events(
                StreamNames.COMMAND_EVENTS, ConsumerGroups.EVENT_COLLECTOR, "c1"
            )
        self.collector.redis.xgroup_create.assert_not_awaited()

    async def test_other_redis_response_errors_are_logged_not_raised(self):
        with patch.object(collector_main.redis, "ResponseError", NoGroupError):
            self.collector.redis.xreadgroup.side_effect = NoGroupError("WRONGTYPE Operation")
            result = await self.collector.consume_events(
                StreamNames.COMMAND_EVENTS, ConsumerGroups.EVENT_COLLECTOR, "c1"
            )
        self.assertEqual(result, ([], []))
        self.collector.redis.xgroup_create.assert_not_awaited()


class TestCollectorAckCount(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.collector = EventCollector()
        self.collector.redis = AsyncMock()

    async def test_partial_ack_logs_warning(self):
        self.collector.redis.xack.return_value = 0
        with self.assertLogs("event-collector", level="WARNING") as logs:
            ok = await self.collector._ack_messages_with_retry(
                StreamNames.AUTH_EVENTS, ["1-0", "2-0", "3-0"]
            )
        self.assertTrue(ok)
        self.assertTrue(any("acknowledged 0/3" in line for line in logs.output))

    async def test_full_ack_logs_no_warning(self):
        self.collector.redis.xack.return_value = 2
        with patch.object(collector_main.logger, "warning") as warn:
            await self.collector._ack_messages_with_retry(StreamNames.AUTH_EVENTS, ["1-0", "2-0"])
        warn.assert_not_called()


class TestStreamProcessorRetention(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.client = RedisClient()
        self.client.redis = AsyncMock()

    async def test_publish_is_bounded_with_approximate_maxlen(self):
        self.client.redis.xadd.return_value = "1-0"
        await self.client.publish("intent:predictions", {"k": "v"})
        call = self.client.redis.xadd.call_args
        self.assertEqual(call.args[0], "intent:predictions")
        self.assertEqual(call.kwargs.get("maxlen"), getattr(sp_settings, "output_stream_maxlen", 10000))
        self.assertIs(call.kwargs.get("approximate"), True)

    async def test_nogroup_recreates_group_with_configured_start_id(self):
        self.client.redis.xreadgroup.side_effect = NoGroupError(NOGROUP_MSG)
        result = await self.client.read_batch("honeypot:commands")
        self.assertEqual(result, [])
        self.client.redis.xgroup_create.assert_awaited_once_with(
            "honeypot:commands", sp_settings.consumer_group, id=sp_settings.from_id, mkstream=True
        )

    async def test_nogroup_warning_is_rate_limited(self):
        self.client.redis.xreadgroup.side_effect = NoGroupError(NOGROUP_MSG)
        with self.assertLogs(sp_redis_module.logger, level="WARNING") as logs:
            for _ in range(4):
                await self.client.read_batch("honeypot:commands")
        self.assertEqual(len([line for line in logs.output if "NOGROUP" in line]), 1)

    async def test_partial_ack_logs_warning(self):
        self.client.redis.xack.return_value = 1
        with self.assertLogs(sp_redis_module.logger, level="WARNING") as logs:
            count = await self.client.ack("honeypot:auth", ["1-0", "2-0"])
        self.assertEqual(count, 1)
        self.assertTrue(any("acknowledged 1/2" in line for line in logs.output))


if __name__ == "__main__":
    unittest.main()
