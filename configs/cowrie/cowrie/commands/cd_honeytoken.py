"""
CloudDecept live credential honeytokens for Cowrie (G10).

Loaded as a Cowrie "command module" so it is imported once at startup, before any
session. It registers no commands. When CD_HONEYTOKENS=on and CD_HONEYTOKEN_SECRET is set:

  1. /root/.aws/ with `credentials` and `config` is added to the base fake filesystem
     (once, at startup, before any session exists; sessions copy the tree on first write).
  2. Reading /root/.aws/credentials (cat, head, grep, base64, SFTP, ...) returns keys unique
     to that session (see honeytoken_core). A file the session overwrote is served as is.
  3. The first read per session is recorded: a `cowrie.deception.honeytoken` event in the
     Cowrie JSON log (durable), and a POST to the API, which stores it in
     clouddecept.deception_actions. The POST is retried; if it still fails the Cowrie log
     line remains the record. Neither contains the secret part of the key.

When the switch is off, nothing is added or patched and the honeypot behaves as before.
"""
from __future__ import annotations

import json
import os
import posixpath
import stat
import time
import urllib.request

from twisted.internet import threads
from twisted.logger import Logger

from cowrie.commands import honeytoken_core as core
from cowrie.shell import command as _command
from cowrie.shell import fs as _fs
from cowrie.shell import honeyfs as _honeyfs

commands: dict = {}  # no commands; this module only extends the filesystem

_log = Logger()
_SECRET = os.environ.get("CD_HONEYTOKEN_SECRET", "").encode()
_API_URL = os.environ.get("CD_DECEPTION_API_URL", "http://backend-api:8004").rstrip("/")
_TOKEN = os.environ.get("CD_DECEPTION_TOKEN", "")
_TOKEN_HEADER = "X-CD-Deception-Token"
ENABLED = core.enabled(os.environ)


def _node(name, ntype, size, mode, ctime, contents):
    return [name, ntype, 0, 0, size, mode, ctime, contents, None, None]


def _install_decoy_files() -> bool:
    root = _honeyfs.get_tree()
    home = next((c for c in root[_fs.A_CONTENTS] if c[_fs.A_NAME] == "root"), None)
    if home is None or not isinstance(home[_fs.A_CONTENTS], list):
        _log.warn("honeytokens: /root not found in the fake filesystem; not installed")
        return False
    if any(c[_fs.A_NAME] == ".aws" for c in home[_fs.A_CONTENTS]):
        _log.warn("honeytokens: /root/.aws already exists; not installed")
        return False
    ctime = time.time() - 86 * 24 * 3600
    aws_dir = _node(".aws", _fs.T_DIR, 4096, stat.S_IFDIR | 0o700, ctime, [])
    aws_dir[_fs.A_CONTENTS].append(
        _node("credentials", _fs.T_FILE, core.CREDENTIALS_SIZE, stat.S_IFREG | 0o600, ctime, core.PLACEHOLDER)
    )
    aws_dir[_fs.A_CONTENTS].append(
        _node("config", _fs.T_FILE, len(core.CONFIG_BYTES), stat.S_IFREG | 0o600, ctime, core.CONFIG_BYTES)
    )
    home[_fs.A_CONTENTS].append(aws_dir)
    return True


def _post(payload: dict) -> bool:
    body = json.dumps(payload).encode()
    last = "not attempted"
    for attempt in range(4):
        try:
            req = urllib.request.Request(
                f"{_API_URL}/internal/deception/live-deliveries",
                data=body,
                method="POST",
                headers={"Content-Type": "application/json", _TOKEN_HEADER: _TOKEN},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                if 200 <= resp.status < 300:
                    return True
        except Exception as e:  # noqa: BLE001 - logged below, retried
            last = repr(e)
        else:
            last = f"HTTP {resp.status}"
        time.sleep(2 ** attempt)
    _log.error(
        "honeytokens: delivery {event_id} not stored by the API ({err}); the Cowrie log line is the record",
        event_id=payload.get("event_id"), err=last,
    )
    return False


def _record(fs, path: str, key_id: str, secret_key: str, session_id: str) -> None:
    payload = core.delivery_payload(session_id, path, key_id, secret_key, time.time())
    events = getattr(fs, "_cd_events", None) or getattr(fs, "events", None)
    if events is not None:
        events.dispatch(
            core.EVENT_ID,
            "served synthetic decoy credentials at %(path)s",
            **{k: v for k, v in payload.items() if k != "session_id"},
        )
    else:
        _log.info("honeytokens: served {path} (unattributed)", path=path)
    threads.deferToThread(_post, payload)


def _session_of(fs) -> str:
    events = getattr(fs, "_cd_events", None) or getattr(fs, "events", None)
    identity = getattr(events, "identity", None) or {}
    return core.session_label(identity.get("session"))


_orig_file_contents = _fs.HoneyPotFilesystem.file_contents


def _file_contents(self, target: str) -> bytes:
    data = _orig_file_contents(self, target)
    if data != core.PLACEHOLDER:
        return data  # any other file, or a credentials file this session overwrote
    try:
        path = self.resolve_path(target, posixpath.dirname(target))
    except Exception:  # noqa: BLE001
        path = core.CREDENTIALS_PATH
    session_id = _session_of(self)
    key_id, secret_key = core.derive(_SECRET, session_id)
    served = self.__dict__.setdefault("_cd_served", set())
    if path not in served:
        served.add(path)
        try:
            _record(self, path, key_id, secret_key, session_id)
        except Exception as e:  # noqa: BLE001 - recording must never break the shell
            _log.error("honeytokens: could not record delivery: {err}", err=repr(e))
    return core.render(key_id, secret_key)


_orig_command_init = _command.HoneyPotCommand.__init__


def _command_init(self, protocol, *args):
    _orig_command_init(self, protocol, *args)
    try:
        if getattr(self.fs, "_cd_events", None) is None:
            self.fs._cd_events = getattr(protocol, "events", None)
    except Exception:  # noqa: BLE001
        pass


if ENABLED:
    if _install_decoy_files():
        _fs.HoneyPotFilesystem.file_contents = _file_contents
        _command.HoneyPotCommand.__init__ = _command_init
        _log.info("honeytokens: ON ({policy})", policy=core.POLICY_VERSION)
    else:
        ENABLED = False
else:
    _log.info("honeytokens: off")
