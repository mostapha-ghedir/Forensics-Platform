"""Append-only, hash-chained chain-of-custody log (JSON Lines)."""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


class CustodyError(Exception):
    """The custody log is corrupt or has been tampered with."""


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    blob = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _default_actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - getuser can fail in odd environments
        return "unknown"


class CustodyLog:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def append(self, action: str, *, actor: str | None = None, **details: Any) -> dict[str, Any]:
        with self._lock:
            entries = self.entries()
            entry: dict[str, Any] = {
                "seq": len(entries) + 1,
                "ts": utc_now_iso(),
                "actor": actor or _default_actor(),
                "action": action,
                "details": details,
                "prev_hash": entries[-1]["hash"] if entries else GENESIS_HASH,
            }
            entry["hash"] = _digest(entry)
            line = json.dumps(entry, sort_keys=True, ensure_ascii=False)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            return entry

    def verify(self) -> int:
        """Return the number of valid entries, or raise CustodyError."""
        prev = GENESIS_HASH
        entries = self.entries()
        for i, entry in enumerate(entries, start=1):
            if entry.get("seq") != i:
                raise CustodyError(f"entry {i}: unexpected seq {entry.get('seq')}")
            if entry.get("prev_hash") != prev:
                raise CustodyError(f"entry {i}: broken hash chain")
            if entry.get("hash") != _digest(entry):
                raise CustodyError(f"entry {i}: content does not match its hash")
            prev = entry["hash"]
        return len(entries)
