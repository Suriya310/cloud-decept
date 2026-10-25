"""
Regression test for Redis XACK positional argument order across CloudDecept services:
1. Collector: self.redis.xack(stream, ConsumerGroups.EVENT_COLLECTOR, *message_ids)
2. Stream Processor: self.redis.xack(stream, settings.consumer_group, *message_ids)

Verifies compliance with redis-py 5.0.1 signature:
xack(name: KeyT, groupname: GroupT, *ids: StreamIdT) -> ResponseT
"""
import sys
import os
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

# Ensure paths for stream-processor directory and repo root
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SP_DIR = os.path.join(REPO_ROOT, "services", "stream-processor")
if SP_DIR not in sys.path:
    sys.path.insert(0, SP_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# Mock third-party dependencies if needed
for mod in ["clickhouse_connect", "httpx", "redis", "redis.asyncio", "fastapi", "fastapi.responses"]:
    sys.modules.setdefault(mod, MagicMock())

if "pydantic_settings" not in sys.modules:
    try:
        import pydantic_settings
    except ImportError:
        mock_ps = MagicMock()
        class MockBaseSettings:
            consumer_group = "stream-processor-group"
            consumer_name = "stream-processor-test"
            redis_url = "redis://localhost:6379"
        mock_ps.BaseSettings = MockBaseSettings
        sys.modules["pydantic_settings"] = mock_ps

from src.redis_client import RedisClient
from src.config import settings
from backend.collector.main import EventCollector, ConsumerGroups, StreamNames


class TestStreamProcessorRedisAck(unittest.IsolatedAsyncioTestCase):
    """Verify Stream Processor RedisClient.ack positional argument order."""

    async def asyncSetUp(self):
        self.client = RedisClient()
        self.client.redis = AsyncMock()

    async def test_ack_positional_arguments_order(self):
        """Verify stream is passed first, group second, and IDs third+."""
        self.client.redis.xack = AsyncMock(return_value=3)
        stream_name = "honeypot:commands"
        msg_ids = ["100-0", "101-0", "102-0"]

        count = await self.client.ack(stream_name, msg_ids)

        self.assertEqual(count, 3)
        # Verify positional args: (stream, group, *message_ids)
        self.client.redis.xack.assert_called_once()
        args, kwargs = self.client.redis.xack.call_args
        self.assertEqual(args[0], stream_name, "Arg 0 must be stream key name")
        self.assertEqual(args[1], settings.consumer_group, "Arg 1 must be consumer group")
        self.assertEqual(args[2:], tuple(msg_ids), "Arg 2+ must be message IDs")

    async def test_ack_empty_or_no_redis(self):
        """Verify early exit when redis is not initialized or message_ids is empty."""
        count = await self.client.ack("honeypot:commands", [])
        self.assertEqual(count, 0)
        self.client.redis.xack.assert_not_called()

        self.client.redis = None
        count = await self.client.ack("honeypot:commands", ["100-0"])
        self.assertEqual(count, 0)

    async def test_ack_handles_redis_error_gracefully(self):
        """Verify exceptions are caught and return 0."""
        self.client.redis.xack = AsyncMock(side_effect=Exception("Redis connection error"))
        count = await self.client.ack("honeypot:commands", ["100-0"])
        self.assertEqual(count, 0)


class TestCollectorXackOrderRegression(unittest.IsolatedAsyncioTestCase):
    """Verify Collector._ack_messages_with_retry argument order."""

    async def asyncSetUp(self):
        self.collector = EventCollector()
        self.collector.redis = AsyncMock()
        self.collector.clickhouse = MagicMock()

    async def test_collector_xack_call_order(self):
        """Collector must invoke xack(stream, ConsumerGroups.EVENT_COLLECTOR, *ids)."""
        self.collector.redis.xack = AsyncMock(return_value=2)
        stream = StreamNames.COMMAND_EVENTS
        ids = ["cmd-msg-1", "cmd-msg-2"]

        result = await self.collector._ack_messages_with_retry(stream, ids)
        self.assertTrue(result)

        self.collector.redis.xack.assert_called_once()
        args, _ = self.collector.redis.xack.call_args
        self.assertEqual(args[0], stream, "First argument must be stream key name")
        self.assertEqual(args[1], ConsumerGroups.EVENT_COLLECTOR, "Second argument must be consumer group")
        self.assertEqual(args[2:], tuple(ids), "Subsequent arguments must be message IDs")


if __name__ == "__main__":
    unittest.main()