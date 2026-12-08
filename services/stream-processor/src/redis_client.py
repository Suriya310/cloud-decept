"""
Redis client wrapper for Stream Processor.
Provides high-level stream operations with consumer group support.
"""

import asyncio
import json
import logging
import socket
import uuid
from typing import Any, Dict, List, Optional, Tuple

import redis.asyncio as redis

from src.config import settings

logger = logging.getLogger(__name__)

# Minimum seconds between repeated NOGROUP recovery warnings for one stream.
NOGROUP_LOG_INTERVAL_SEC = 60.0


class RedisClient:
    """Async Redis client with stream consumer group support."""

    def __init__(self):
        self.redis: Optional[redis.Redis] = None
        self.consumer_name = settings.consumer_name or f"stream-processor-{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        self._nogroup_last_log: Dict[str, float] = {}

    async def connect(self) -> None:
        """Initialize Redis connection."""
        self.redis = redis.from_url(
            settings.redis_url,
            encoding="utf-8",
            decode_responses=True,
            max_connections=20,
        )
        await self.redis.ping()
        logger.info(f"Redis connected: {settings.redis_url}")
        logger.info(f"Consumer name: {self.consumer_name}")

        # Ensure consumer group exists for all honeypot streams
        await self._ensure_consumer_groups()

    async def close(self) -> None:
        """Close Redis connection."""
        if self.redis:
            await self.redis.close()

    async def _ensure_consumer_groups(self) -> None:
        """Create consumer groups for honeypot streams."""
        if not self.redis:
            return

        streams = [
            "honeypot:sessions",
            "honeypot:commands",
            "honeypot:auth",
            "honeypot:files",
        ]

        for stream in streams:
            try:
                await self.redis.xgroup_create(
                    stream, settings.consumer_group, id=settings.from_id, mkstream=True
                )
                logger.info(f"Created consumer group '{settings.consumer_group}' for stream '{stream}'")
            except Exception as e:
                if "BUSYGROUP" in str(e):
                    logger.debug(f"Consumer group already exists for stream '{stream}'")
                else:
                    logger.warning(f"Could not create consumer group for {stream}: {e}")

    async def read_batch(
        self, stream: str, count: int = None, block_ms: int = 5000, start_id: str = ">"
    ) -> List[Tuple[str, Dict[str, Any]]]:
        """
        Read a batch of messages from a stream using consumer group.
        start_id=">" reads new messages; start_id="0" re-reads this consumer's own
        pending (delivered but unacknowledged) messages.
        Returns list of (message_id, event_data) tuples.
        """
        if not self.redis:
            raise RuntimeError("Redis not connected")

        count = count or settings.batch_size

        try:
            results = await self.redis.xreadgroup(
                settings.consumer_group,
                self.consumer_name,
                {stream: start_id},
                count=count,
                block=block_ms if start_id == ">" else None,
            )

            messages = []
            for stream_name, messages_list in results:
                for msg_id, msg_data in messages_list:
                    # Parse the event data from the 'data' field
                    if not msg_data:
                        # Pending entry whose payload was already trimmed from the
                        # stream (possible when re-reading own PEL): ack it, don't retry.
                        logger.warning(f"Message {msg_id} on {stream} has no payload (trimmed); will ACK")
                        messages.append((msg_id, {}))
                        continue
                    try:
                        event_data = json.loads(msg_data.get("data", "{}"))
                        messages.append((msg_id, event_data))
                    except json.JSONDecodeError as e:
                        logger.warning(f"Failed to parse message {msg_id}: {e}")
                        # Still include the message for ACK but with empty data
                        messages.append((msg_id, {}))

            return messages

        except Exception as e:
            if "NOGROUP" in str(e):
                await self._recover_missing_group(stream)
                return []
            logger.error(f"Error reading from {stream}: {e}")
            return []

    async def _recover_missing_group(self, stream: str) -> None:
        """Recreate a consumer group that vanished at runtime (e.g. Redis eviction).

        Uses the configured start id (default "$", new events only) so recovery
        never replays a historical backlog into the AI pipeline. Rate-limited log.
        """
        try:
            await self.redis.xgroup_create(
                stream, settings.consumer_group, id=settings.from_id, mkstream=True
            )
            outcome = "recreated"
        except Exception as e:
            outcome = "already present" if "BUSYGROUP" in str(e) else f"recreate failed: {e}"

        now = asyncio.get_running_loop().time()
        last = self._nogroup_last_log.get(stream)
        if last is None or now - last >= NOGROUP_LOG_INTERVAL_SEC:
            self._nogroup_last_log[stream] = now
            logger.warning(
                f"NOGROUP on {stream} for group {settings.consumer_group}: "
                f"consumer group {outcome} (id={settings.from_id})"
            )

    async def ack(self, stream: str, message_ids: List[str]) -> int:
        """Acknowledge processed messages."""
        if not self.redis or not message_ids:
            return 0

        try:
            count = await self.redis.xack(stream, settings.consumer_group, *message_ids)
            if isinstance(count, int) and not isinstance(count, bool) and count < len(message_ids):
                logger.warning(
                    f"XACK on {stream} acknowledged {count}/{len(message_ids)} messages; "
                    f"{len(message_ids) - count} were not in the {settings.consumer_group} PEL"
                )
            logger.debug(f"ACKed {count} messages from {stream}")
            return count
        except Exception as e:
            logger.error(f"Failed to ACK messages from {stream}: {e}")
            return 0

    async def publish(self, stream: str, event_data: Dict[str, Any]) -> Optional[str]:
        """
        Publish event to output stream.
        Returns message ID or None on failure.
        """
        if not self.redis:
            raise RuntimeError("Redis not connected")

        try:
            envelope = {
                "data": json.dumps(event_data, default=str),
            }
            msg_id = await self.redis.xadd(
                stream,
                envelope,
                maxlen=getattr(settings, "output_stream_maxlen", 10000),
                approximate=True,
            )
            return msg_id
        except Exception as e:
            logger.error(f"Failed to publish to {stream}: {e}")
            return None

    async def get_stream_length(self, stream: str) -> int:
        """Get stream length."""
        if not self.redis:
            return 0
        try:
            return await self.redis.xlen(stream)
        except Exception:
            return 0

    async def get_consumer_group_info(self, stream: str) -> list:
        """Get consumer group info for a stream."""
        if not self.redis:
            return []
        try:
            return await self.redis.xinfo_groups(stream)
        except Exception:
            return []