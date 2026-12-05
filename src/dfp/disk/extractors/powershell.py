"""Deep extractor: PowerShell command history and transcripts from disk.

Provided artifacts: command_history. Requires file_record (to locate files).

Two sources, both stored as plain text on disk (T1059.001 evidence):
  * PSReadLine ConsoleHost_history.txt (one command per line) — the
    interactive-session history; commands have no per-line time, so every row
    says the file's mtime is only an upper bound (the file is rewritten on
    every session end).
  * PowerShell transcripts (Windows PowerShell *\\transcripts\\*.txt and PS 7
    Power*Transcripts) — richer: start-time, username, host application and
    the invoked commands, each preceded by a "Command invocation"/prompt
    line.

Parsing is line-oriented and defensive: evidence files are untrusted, so
lines are length-capped and encoding failures degrade to replacement chars
(never an exception). Only command text is extracted; no secrets.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_PS_BYTES = 4 * 1024 * 1024
_MAX_COMMANDS = 20_000

# PSReadLine keeps one file per host; PS 5.1 and PS 7 both live under
# AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\.
_HISTORY_RE = re.compile(
    r"\\users\\[^\\]+\\appdata\\roaming\\microsoft\\windows\\powershell\\"
    r"psreadline\\[^\\]*_history\.txt$",
    re.I,
)
# Transcripts: 5.1 under Documents\WindowsPowerShell, PS7 under
# Documents\PowerShell (both often with a transcripts subfolder, dated files).
_TRANSCRIPT_RE = re.compile(
    r"\\users\\[^\\]+\\documents\\(windows)?powershell\\.*transcript.*\.txt$|"
    r"\\users\\[^\\]+\\documents\\power.*transcripts.*\.txt$",
    re.I,
)

# Transcript header fields ("Username: WIN10\\user")
_FIELD_RE = re.compile(
    r"^(Start time|Username|RunAs user|Host application|Machine)"
    r":\s*(.*)$"
)
# A recorded command: the prompt and the command share one transcript line
# (e.g. "PS C:\\Users\\x> whoami"), or the command follows a
# "Command invocation:"/"Command invocation" marker.
_PROMPT_RE = re.compile(r"^PS\s+[A-Za-z]:[^>]*>\s?(.*)$")
_COMMAND_INV_RE = re.compile(r"^Command (?:invocation|start time)\b", re.I)
_START_TIME_RE = re.compile(r"^(\d{14})$")


def _iso_from_transcript(stamp: str) -> datetime | None:
    """Transcript times are yyyymmddhhmmss in the host's local zone; without
    the zone we record them as-is in UTC and say so (never silently shifted
    twice)."""
    m = _START_TIME_RE.match(stamp.strip())
    if not m:
        return None
    try:
        return datetime(
            int(stamp[0:4]),
            int(stamp[4:6]),
            int(stamp[6:8]),
            int(stamp[8:10]),
            int(stamp[10:12]),
            int(stamp[12:14]),
            tzinfo=UTC,
        )
    except ValueError:
        return None


def parse_history_text(text: str) -> list[str]:
    """PSReadLine history: one command per line; blank lines and whitespace
    noise dropped."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or len(line) > 4096:
            continue
        out.append(line)
        if len(out) >= _MAX_COMMANDS:
            break
    return out


def parse_transcript(text: str) -> dict:
    """Transcript: header fields until the first separator, then commands in
    document order. Time fields are per-file; per-command times come from
    'Command start time' lines where present."""
    header: dict[str, str] = {}
    commands: list[dict] = []
    pending_time: datetime | None = None
    seen_start = False
    for line in text.splitlines()[:6000]:
        if len(line) > 4096:
            continue
        if "Windows PowerShell transcript start" in line:
            seen_start = True
            continue
        if "Windows PowerShell transcript end" in line:
            continue
        m = _FIELD_RE.match(line)
        if m and not commands:
            field, val = m.group(1), m.group(2).strip()
            if field == "Start time":
                header["start_time"] = _iso_from_transcript(val) or ""
                header["start_time_raw"] = val
            else:
                header[field.lower().replace(" ", "_")] = val[:256]
            continue
        m = _COMMAND_INV_RE.match(line)
        if m and "start time" in line.lower():
            stamp = line.split(":", 1)[-1].strip()
            pending_time = _iso_from_transcript(stamp)
            continue
        if m:
            continue
        m = _PROMPT_RE.match(line)
        if m and seen_start:
            cmd = m.group(1).strip()
            if cmd:
                commands.append(
                    {
                        "command": cmd[:4096],
                        "command_time": pending_time or header.get("start_time") or None,
                    }
                )
                pending_time = None
                if len(commands) >= _MAX_COMMANDS:
                    break
    return {"header": header, "commands": commands}


class DiskPowershell:
    """Extract PSReadLine history and transcript commands from the listing."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for frow in files.to_pylist():
                if frow.get("snapshot_id") or frow.get("is_dir"):
                    continue
                path = frow.get("path") or ""
                if not (_HISTORY_RE.search(path) or _TRANSCRIPT_RE.search(path)):
                    continue
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(path), _MAX_PS_BYTES)
                if not blob:
                    continue
                text = blob.decode("utf-8", "replace")
                mtime = frow.get("mtime")
                if _TRANSCRIPT_RE.search(path):
                    parsed = parse_transcript(text)
                    header = parsed["header"]
                    for i, c in enumerate(parsed["commands"]):
                        rows.append(
                            {
                                "source_path": path,
                                "kind": "transcript",
                                "host": header.get("machine"),
                                "username": header.get("username"),
                                "command": c["command"],
                                "command_time": c["command_time"],
                                "sequence": i,
                                "note": (
                                    "transcript times are host-local, recorded as UTC"
                                    if c["command_time"]
                                    else None
                                ),
                                "source_ref": f"ps:{path}:{i}",
                            }
                        )
                else:
                    mtime_note = (
                        f"no per-command time; file mtime "
                        f"{mtime.isoformat() if mtime else 'unknown'} is an upper bound"
                    )
                    for i, cmd in enumerate(parse_history_text(text)):
                        rows.append(
                            {
                                "source_path": path,
                                "kind": "psreadline",
                                "host": None,
                                "username": None,
                                "command": cmd,
                                "command_time": None,
                                "sequence": i,
                                "note": mtime_note,
                                "source_ref": f"ps:{path}:{i}",
                            }
                        )
        finally:
            img.close()
        yield ExtractionResult(
            "powershell_history",
            build_table(
                "powershell_history",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.powershell",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
