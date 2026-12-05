"""Deep extractor: bash/zsh/WSL command histories from disk.

Provided artifacts: command_history (shared with the PowerShell extractor).
Requires file_record (to locate files).

\\Users\\<u>\\.bash_history, .sh_history, .zsh_history plus the WSL mirrors
(\\Users\\<u>\\AppData\\Local\\Packages\\<distro>\\LocalState\\rootfs\\root\\...):
plain-text command histories, one command per line (multi-line commands are
continuations, and bash wraps them with leading history markers). zsh
extended history records ": <unixtime>:<elapsed>;command" — the per-command
time is extracted and converted; bash history rows carry no time, so the
row's note bounds them by the file mtime (upper bound, rewritten per
session).

Attackers abuse WSL/Git-Bash shells for the same reasons they abuse
PowerShell (T1059.004); this brings their histories into the same
command_history artifact the reasoner already understands.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_COMMANDS = 20_000
_ZSH_RE = re.compile(r"^:\s*(\d{9,11}):\d+;(.*)$")


def parse_shell_history(text: str, kind: str) -> list[dict]:
    """Command lines; zsh extended-history lines carry their Unix time."""
    out: list[dict] = []
    pending: list[str] = []  # continuation lines of a multi-line command
    for line in text.splitlines():
        if len(line) > 4096:
            line = line[:4096]
        if line.strip().startswith("#") and not pending:
            continue
        pending.append(line)
        joined = "\n".join(pending)
        m = _ZSH_RE.match(joined) if kind == "zsh" else None
        if m:
            try:
                when = datetime.fromtimestamp(int(m.group(1)), tz=UTC)
            except (OverflowError, OSError, ValueError):
                when = None
            out.append({"command": m.group(2), "command_time": when})
            pending = []
        elif kind != "zsh":
            out.append({"command": joined, "command_time": None})
            pending = []
        if len(out) >= _MAX_COMMANDS:
            break
    return out


class DiskShellHistory:
    """Extract bash/zsh history files from the file listing."""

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
                path = (frow.get("path") or "").lower()
                name = path.rsplit("\\", 1)[-1]
                kind = None
                if name in (".bash_history", ".sh_history"):
                    kind = "bash"
                elif name == ".zsh_history":
                    kind = "zsh"
                elif name.endswith("_history") and "\\localstate\\rootfs\\" in path:
                    kind = "wsl_bash"
                if kind is None:
                    continue
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_FILE_BYTES)
                if not blob:
                    continue
                mtime = frow.get("mtime")
                note = (
                    "no per-command time; file mtime "
                    f"{mtime.isoformat() if mtime else 'unknown'} is an upper bound"
                )
                for i, entry in enumerate(
                    parse_shell_history(blob.decode("utf-8", "replace"), kind)
                ):
                    rows.append(
                        {
                            "source_path": frow["path"],
                            "kind": kind,
                            "host": None,
                            "username": None,
                            "command": entry["command"],
                            "command_time": entry["command_time"],
                            "sequence": i,
                            "note": None if entry["command_time"] else note,
                            "source_ref": f"sh:{frow['path']}:{i}",
                        }
                    )
        finally:
            img.close()
        yield ExtractionResult(
            "command_history",
            build_table(
                "command_history",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.shell_history",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
