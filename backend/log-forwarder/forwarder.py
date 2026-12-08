#!/usr/bin/env python3
"""
Log Forwarder - Tails Cowrie JSON log file and forwards events to Event Collector.

Maps Cowrie event types to CloudDecept event schema and POSTs to /ingest endpoint.
Includes GeoIP enrichment for attacker IPs.
"""

import asyncio
import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional, Dict

import httpx

# GeoIP support (optional - graceful fallback if not available)
try:
    import geoip2.database
    GEOIP_AVAILABLE = True
except ImportError:
    GEOIP_AVAILABLE = False
    print("WARNING: geoip2 not available - GeoIP enrichment disabled")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)
logger = logging.getLogger("log-forwarder")

# Configuration
COWRIE_LOG_PATH = os.getenv("COWRIE_LOG_PATH", "/cowrie/var/log/cowrie/cowrie.json")
EVENT_COLLECTOR_URL = os.getenv("EVENT_COLLECTOR_URL", "http://event-collector:8000")
INGEST_ENDPOINT = f"{EVENT_COLLECTOR_URL}/ingest"
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "10"))
BATCH_TIMEOUT = float(os.getenv("BATCH_TIMEOUT", "1.0"))
FORWARDER_SOURCE = os.getenv("FORWARDER_SOURCE", "cowrie_ssh")
GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH", "/usr/share/GeoIP/GeoLite2-Country.mmdb")

# Delivery guarantees (Finding E). The committed read position is persisted so
# a restart resumes where delivery stopped instead of at end-of-file, events
# the collector rejects are retried, and events that keep failing are written
# to a dead-letter file instead of being dropped.
STATE_PATH = os.getenv("FORWARDER_STATE_PATH", "/state/position.json")
DEAD_LETTER_PATH = os.getenv("FORWARDER_DEAD_LETTER_PATH", "/state/dead_letter.jsonl")
MAX_EVENT_ATTEMPTS = int(os.getenv("FORWARDER_MAX_EVENT_ATTEMPTS", "20"))
MAX_BUFFER_EVENTS = int(os.getenv("FORWARDER_MAX_BUFFER_EVENTS", "10000"))
MAX_RETRY_BACKOFF_SEC = float(os.getenv("FORWARDER_MAX_RETRY_BACKOFF_SEC", "30"))
POLL_INTERVAL_SEC = 0.5

# Cowrie event type mapping to CloudDecept event types
COWRIE_EVENT_MAP = {
    "cowrie.session.connect": "session_start",
    "cowrie.session.closed": "session_end",
    "cowrie.login.failed": "auth",
    "cowrie.login.success": "auth",
    "cowrie.command.input": "command",
    "cowrie.command.failed": "command",
    "cowrie.command.success": "command",
    "cowrie.session.input": "command",  # interactive input
    "cowrie.session.file_download": "file_transfer",
    "cowrie.session.file_upload": "file_transfer",
}


class GeoIPEnricher:
    """Enriches IP addresses with GeoIP data using local MaxMind database."""

    def __init__(self, db_path: str = GEOIP_DB_PATH):
        self.db_path = db_path
        self.reader = None
        self.enabled = GEOIP_AVAILABLE and os.path.exists(db_path)

        if self.enabled:
            try:
                self.reader = geoip2.database.Reader(db_path)
                logger.info(f"GeoIP enrichment enabled using {db_path}")
            except Exception as e:
                logger.error(f"Failed to initialize GeoIP reader: {e}")
                self.enabled = False
        else:
            if not GEOIP_AVAILABLE:
                logger.warning("GeoIP enrichment disabled: geoip2 package not installed")
            else:
                logger.warning(f"GeoIP enrichment disabled: database not found at {db_path}")

    def lookup(self, ip: str) -> Dict[str, str]:
        """Look up country and ASN for an IP address."""
        result = {"country": "", "asn": ""}

        if not self.enabled or not self.reader:
            return result

        # Skip private/internal IPs
        if self._is_private_ip(ip):
            return result

        try:
            response = self.reader.country(ip)
            if response.country and response.country.iso_code:
                result["country"] = response.country.iso_code
        except Exception as e:
            logger.debug(f"GeoIP lookup failed for {ip}: {e}")

        return result

    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is private/internal."""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return True
            first = int(parts[0])
            second = int(parts[1])
            # Private ranges: 10.x.x.x, 172.16-31.x.x, 192.168.x.x, 127.x.x.x, 0.0.0.0
            if first == 10:
                return True
            if first == 172 and 16 <= second <= 31:
                return True
            if first == 192 and second == 168:
                return True
            if first == 127:
                return True
            if ip == "0.0.0.0":
                return True
        except Exception:
            return True
        return False

    def close(self):
        """Close the GeoIP reader."""
        if self.reader:
            self.reader.close()


class LogForwarder:
    """Tails a JSON log file and forwards events to HTTP endpoint.

    Delivery model (at-least-once):
    - Each buffered entry records the file inode and byte offset of the line it
      came from. The committed position is the source of the oldest undelivered
      entry (or the read position when the buffer is empty) and is persisted to
      STATE_PATH, so a restart re-reads anything not yet delivered.
    - Rotation is detected by inode: the old file is drained to EOF before the
      new file is opened at offset 0. Only complete (newline-terminated) lines
      are consumed.
    - The collector answers HTTP 200 with a per-event success flag. Rejected
      events are retried with backoff; after MAX_EVENT_ATTEMPTS they are written
      to DEAD_LETTER_PATH (never silently dropped). If the collector is
      unreachable the whole batch stays buffered without using up attempts.
    - Reading pauses when MAX_BUFFER_EVENTS are buffered (backpressure); the
      unread data stays in the log file and is read once delivery resumes.
    """

    def __init__(
        self,
        log_path: Optional[str] = None,
        state_path: Optional[str] = None,
        dead_letter_path: Optional[str] = None,
        geoip: Optional["GeoIPEnricher"] = None,
    ):
        self.log_path = Path(log_path or COWRIE_LOG_PATH)
        self.state_path = Path(state_path or STATE_PATH)
        self.dead_letter_path = Path(dead_letter_path or DEAD_LETTER_PATH)
        self.client: Optional[httpx.AsyncClient] = None
        # Entries: {"event": dict, "src": [inode, line_offset], "attempts": int}
        self.buffer: list[dict] = []
        self.last_flush = time.time()
        self.geoip = geoip if geoip is not None else GeoIPEnricher()
        self.fh = None            # open binary handle of the file being read
        self.inode: Optional[int] = None
        self.offset = 0           # byte offset after the last complete line consumed
        self.partial = b""        # trailing bytes of an incomplete line
        self.fail_streak = 0
        self.next_flush_at = 0.0
        self._saved_state: Optional[tuple] = None
        self.stopping = False

    async def initialize(self):
        """Initialize HTTP client, wait for the log file, and open it."""
        if self.client is None:
            self.client = httpx.AsyncClient(timeout=30.0)

        while not self.log_path.exists():
            logger.info(f"Waiting for log file: {self.log_path}")
            await asyncio.sleep(2)

        self._open_initial()

    async def close(self):
        """Try a final flush, persist the committed position, close resources."""
        try:
            await self.flush()
        except Exception as e:
            logger.error(f"Final flush failed: {e}")
        self._save_state(force=True)
        if self.fh:
            self.fh.close()
        if self.client:
            await self.client.aclose()
        if self.geoip:
            self.geoip.close()

    # ------------------------------------------------------------------ state

    def _load_state(self) -> Optional[dict]:
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                state = json.load(f)
            if isinstance(state.get("inode"), int) and isinstance(state.get("offset"), int):
                return state
            logger.warning(f"Ignoring malformed state file {self.state_path}")
        except FileNotFoundError:
            return None
        except Exception as e:
            logger.warning(f"Could not read state file {self.state_path}: {e}")
        return None

    def committed_position(self) -> tuple:
        """(inode, offset) of the oldest data not yet delivered."""
        if self.buffer:
            inode, offset = self.buffer[0]["src"]
            return inode, offset
        return self.inode, self.offset

    def _save_state(self, force: bool = False):
        inode, offset = self.committed_position()
        if inode is None:
            return
        if not force and self._saved_state == (inode, offset):
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"inode": inode, "offset": offset, "updated": time.time()}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.state_path)
            self._saved_state = (inode, offset)
        except Exception as e:
            logger.error(f"Failed to persist position to {self.state_path}: {e}")

    # ---------------------------------------------------------------- reading

    def _find_by_inode(self, inode: int) -> Optional[Path]:
        """Find a (rotated) file in the log directory with the given inode."""
        try:
            for p in self.log_path.parent.iterdir():
                try:
                    if p.is_file() and p.stat().st_ino == inode:
                        return p
                except OSError:
                    continue
        except OSError:
            pass
        return None

    def _open(self, path: Path, offset: int):
        if self.fh:
            self.fh.close()
        self.fh = open(path, "rb")
        self.inode = os.fstat(self.fh.fileno()).st_ino
        size = os.fstat(self.fh.fileno()).st_size
        if offset > size:
            logger.warning(f"Saved offset {offset} beyond size {size} of {path}; reading from start")
            offset = 0
        self.fh.seek(offset)
        self.offset = offset
        self.partial = b""

    def _open_initial(self):
        state = self._load_state()
        current_inode = self.log_path.stat().st_ino
        if state is None:
            # First run without saved state: start at end (no history replay).
            self._open(self.log_path, self.log_path.stat().st_size)
            logger.info(f"No saved position; starting tail at end ({self.offset})")
        elif state["inode"] == current_inode:
            self._open(self.log_path, state["offset"])
            logger.info(f"Resuming {self.log_path} at saved offset {self.offset}")
        else:
            rotated = self._find_by_inode(state["inode"])
            if rotated is not None:
                self._open(rotated, state["offset"])
                logger.info(f"Resuming rotated file {rotated} at offset {self.offset}, then {self.log_path}")
            else:
                self._open(self.log_path, 0)
                logger.warning(
                    "Saved position refers to a file that no longer exists; "
                    f"reading {self.log_path} from start"
                )
        self._saved_state = None
        self._save_state(force=True)

    async def poll(self) -> int:
        """Read complete new lines into the buffer; handle rotation/truncation.

        Returns the number of events buffered.
        """
        if self.fh is None:
            return 0
        added = 0
        while len(self.buffer) < MAX_BUFFER_EVENTS:
            chunk = self.fh.read(1024 * 1024)
            if chunk:
                added += await self._consume(chunk)
                continue
            # At EOF of the open file: check for rotation or truncation.
            try:
                st = self.log_path.stat()
            except FileNotFoundError:
                break
            if st.st_ino != self.inode:
                # Rotated: lines may have been appended to the old file between
                # our last read and the rename, so drain it before switching.
                rest = self.fh.read(1024 * 1024)
                if rest:
                    added += await self._consume(rest)
                    continue
                if self.partial:
                    # Rotated file will not grow any more: final line had no newline.
                    added += await self._consume(b"\n")
                logger.info(f"Log rotated (inode {self.inode} -> {st.st_ino}); continuing with new file")
                self._open(self.log_path, 0)
                continue
            if st.st_size < self.fh.tell():
                logger.info("Log file truncated; reading from start")
                self._open(self.log_path, 0)
                continue
            break
        return added

    async def _consume(self, chunk: bytes) -> int:
        data = self.partial + chunk
        lines = data.split(b"\n")
        self.partial = lines.pop()  # incomplete tail (b"" if chunk ended with newline)
        added = 0
        for raw in lines:
            line_offset = self.offset
            self.offset += len(raw) + 1
            mapped = await self._process_line(raw.decode("utf-8", errors="replace"))
            if mapped:
                self.buffer.append({"event": mapped, "src": [self.inode, line_offset], "attempts": 0})
                added += 1
                if len(self.buffer) >= MAX_BUFFER_EVENTS:
                    # Backpressure: leave the rest of the chunk in the file.
                    self.fh.seek(self.offset)
                    self.partial = b""
                    break
        return added

    def _map_event(self, cowrie_event: dict) -> Optional[dict]:
        """Map Cowrie event to CloudDecept ingest schema."""
        event_type = cowrie_event.get("eventid") or cowrie_event.get("event")
        if not event_type:
            logger.warning(f"Event missing eventid: {cowrie_event}")
            return None

        mapped_type = COWRIE_EVENT_MAP.get(event_type)
        if not mapped_type:
            logger.debug(f"No mapping for event type: {event_type}")
            return None

        # Extract session ID
        session_id = cowrie_event.get("session", "unknown")
        src_ip = cowrie_event.get("src_ip", "0.0.0.0")

        # GeoIP enrichment for attacker IP
        geoip_data = self.geoip.lookup(src_ip)

        # Parse timestamp
        timestamp = cowrie_event.get("timestamp")
        if timestamp:
            try:
                dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except Exception:
                dt = datetime.utcnow()
        else:
            dt = datetime.utcnow()

        # Build payload based on event type
        payload = {}

        if mapped_type == "session_start":
            payload = {
                "session_id": session_id,
                "protocol": cowrie_event.get("protocol", "ssh"),
                "client_version": cowrie_event.get("version", ""),
                "client_ip": src_ip,
                "attacker_ip": src_ip,
                "country": geoip_data.get("country", ""),
                "asn": geoip_data.get("asn", ""),
                "org": "",
                "timestamp": dt.isoformat(),
            }
        elif mapped_type == "session_end":
            raw_dur = cowrie_event.get("duration", 0)
            try:
                raw_float = float(raw_dur)
                # Cowrie outputs duration in seconds (float). If > 100,000 it might be ms.
                dur_secs = int(raw_float / 1000) if raw_float > 100000 else int(round(raw_float))
            except (ValueError, TypeError):
                dur_secs = 0
            payload = {
                "session_id": session_id,
                "duration_seconds": dur_secs,
                "commands_executed": 0,  # Could track from command events
                "files_transferred": 0,
                "credentials_tried": 0,
                "intent": "",
                "skill_level": 0,
                "disconnection_reason": cowrie_event.get("message", ""),
                "timestamp": dt.isoformat(),
            }
        elif mapped_type == "auth":
            payload = {
                "session_id": session_id,
                "username": cowrie_event.get("username", ""),
                "password": cowrie_event.get("password", ""),
                "protocol": cowrie_event.get("protocol", "ssh"),
                "success": event_type == "cowrie.login.success",
                "auth_method": cowrie_event.get("auth_method", "password"),
                "timestamp": dt.isoformat(),
            }
        elif mapped_type == "command":
            cmd = cowrie_event.get("input", "")
            logger.info(f"Mapped command event: session={session_id}, src_ip={src_ip}, command={cmd[:50] if cmd else 'empty'}, type={event_type}")
            payload = {
                "session_id": session_id,
                "command": cmd,
                "arguments": [],
                "working_directory": "/home/ubuntu",
                "exit_code": 0 if event_type != "cowrie.command.failed" else 1,
                "duration_ms": 0,
                "intent": "",
                "mitre_techniques": [],
                "timestamp": dt.isoformat(),
            }
        elif mapped_type == "file_transfer":
            payload = {
                "session_id": session_id,
                "filename": cowrie_event.get("filename", ""),
                "size_bytes": cowrie_event.get("size", 0),
                "direction": "download" if "download" in event_type else "upload",
                "protocol": "ssh",
                "timestamp": dt.isoformat(),
            }

        return {
            "source": FORWARDER_SOURCE,
            "event_type": mapped_type,
            "session_id": session_id,
            "attacker_ip": src_ip,
            "timestamp": dt.isoformat(),
            "payload": payload,
        }

    async def _process_line(self, line: str) -> Optional[dict]:
        """Parse and map a single log line."""
        line = line.strip()
        if not line:
            return None

        try:
            cowrie_event = json.loads(line)
        except json.JSONDecodeError as e:
            logger.warning(f"Invalid JSON: {e} - line: {line[:100]}")
            return None

        return self._map_event(cowrie_event)

    def _backoff(self):
        self.fail_streak += 1
        delay = min(MAX_RETRY_BACKOFF_SEC, 0.5 * (2 ** min(self.fail_streak, 10)))
        self.next_flush_at = time.time() + delay

    def _dead_letter(self, entry: dict, error: Any) -> bool:
        """Append an undeliverable event to the dead-letter file. Returns success."""
        try:
            self.dead_letter_path.parent.mkdir(parents=True, exist_ok=True)
            record = {
                "dead_lettered_at": time.time(),
                "attempts": entry["attempts"],
                "error": str(error) if error is not None else None,
                "src": entry["src"],
                "event": entry["event"],
            }
            with open(self.dead_letter_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
                f.flush()
                os.fsync(f.fileno())
            return True
        except Exception as e:
            logger.error(f"Failed to write dead-letter file {self.dead_letter_path}: {e}")
            return False

    async def flush(self, force: bool = False, timeout: float = 10.0) -> bool:
        """Send one batch to the Event Collector.

        Returns True if the buffer made progress (events delivered or
        dead-lettered). Undelivered events stay at the head of the buffer.
        """
        if not self.buffer:
            return False
        if not force and time.time() < self.next_flush_at:
            return False

        batch = self.buffer[:BATCH_SIZE]
        event_types: Dict[str, int] = {}
        for entry in batch:
            et = entry["event"].get("event_type", "unknown")
            event_types[et] = event_types.get(et, 0) + 1
        logger.info(f"Flushing batch: {event_types} (buffered={len(self.buffer)})")
        self.last_flush = time.time()

        try:
            response = await self.client.post(
                f"{EVENT_COLLECTOR_URL}/ingest/batch",
                json=[entry["event"] for entry in batch],
                timeout=timeout,
            )
        except Exception as e:
            logger.error(f"Error flushing events (kept {len(batch)} buffered): {e}")
            self._backoff()
            return False

        if response.status_code != 200:
            logger.error(
                f"Failed to flush batch: HTTP {response.status_code} (kept {len(batch)} buffered)"
            )
            self._backoff()
            return False

        try:
            results = response.json()
        except Exception as e:
            logger.error(f"Unparseable collector response (kept {len(batch)} buffered): {e}")
            self._backoff()
            return False
        if not isinstance(results, list) or len(results) != len(batch):
            logger.error(
                "Collector returned %s results for %d events; keeping batch buffered",
                len(results) if isinstance(results, list) else type(results).__name__,
                len(batch),
            )
            self._backoff()
            return False

        keep: list[dict] = []
        delivered = dead = 0
        for entry, result in zip(batch, results):
            ok = isinstance(result, dict) and result.get("success")
            if ok:
                delivered += 1
                ev = entry["event"]
                if ev.get("event_type") == "command":
                    cmd = ev.get("payload", {}).get("command", "")
                    logger.info(f"  CMD sent: session={ev.get('session_id')}, command={cmd[:50] if cmd else 'empty'}")
                continue
            entry["attempts"] += 1
            error = result.get("error") if isinstance(result, dict) else result
            if entry["attempts"] >= MAX_EVENT_ATTEMPTS and self._dead_letter(entry, error):
                dead += 1
                logger.error(
                    f"Dead-lettered {entry['event'].get('event_type')} event after "
                    f"{entry['attempts']} attempts: {error}"
                )
            else:
                keep.append(entry)

        self.buffer = keep + self.buffer[len(batch):]
        if keep:
            logger.warning(
                f"Collector rejected {len(keep)} of {len(batch)} events; will retry "
                f"(first error: {batch_error(results)})"
            )
            self._backoff()
        else:
            self.fail_streak = 0
            self.next_flush_at = 0.0
        logger.info(f"Flushed {len(batch)} events: {delivered} succeeded, {len(keep)} retrying, {dead} dead-lettered")
        self._save_state()
        return (delivered + dead) > 0

    async def step(self):
        """One iteration: read new lines, deliver when due, persist position."""
        await self.poll()
        if self.buffer and (
            len(self.buffer) >= BATCH_SIZE or time.time() - self.last_flush >= BATCH_TIMEOUT
        ):
            while self.buffer and not self.stopping:
                if not await self.flush():
                    break
                if len(self.buffer) < MAX_BUFFER_EVENTS:
                    await self.poll()
        self._save_state()

    def request_stop(self):
        self.stopping = True
        if getattr(self, "_wake", None) is not None:
            self._wake.set()

    async def tail_log(self):
        """Main tail loop. Flushes on a timer, independent of new log content."""
        logger.info("Starting log tail...")
        self._wake = asyncio.Event()
        while not self.stopping:
            try:
                await self.step()
            except Exception as e:
                logger.error(f"Error in tail loop: {e}")
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=POLL_INTERVAL_SEC)
            except asyncio.TimeoutError:
                pass


def batch_error(results: list) -> Any:
    for r in results:
        if isinstance(r, dict) and not r.get("success"):
            return r.get("error")
    return None


async def main():
    import signal

    forwarder = LogForwarder()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, forwarder.request_stop)
        except (NotImplementedError, RuntimeError):
            pass
    await forwarder.initialize()

    try:
        await forwarder.tail_log()
    finally:
        logger.info("Shutting down: final flush and saving position...")
        if forwarder.buffer:
            await forwarder.flush(force=True, timeout=5.0)
        await forwarder.close()
        logger.info(f"Stopped with {len(forwarder.buffer)} events undelivered (position saved)")


if __name__ == "__main__":
    asyncio.run(main())
