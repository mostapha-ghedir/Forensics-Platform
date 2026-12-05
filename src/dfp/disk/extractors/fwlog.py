"""Deep extractor: Windows firewall log events.

Provided artifacts: fw_event. Requires file_record.

\\Windows\\pfirewall.log (and the domain-profile variants) is a W3C-extended
text log: '#'-prefixed header lines (Version, Time Format, Fields) followed
by space-separated records. The default field order is
time action protocol src-ip dst-ip src-port dst-port size ... path, but the
log SAYS its field order in the "Fields:" header, so the parser follows the
declared order rather than assuming it.

Direction is inferred from the profile's perspective: OUT records have the
local host as src, IN records as dst. Times: the header states the time
format (usually Local); the machine's timezone is not stored in the log, so
timestamps are kept as recorded and every row's note says the timezone is
unknown — they are UTC-labelled only for schema consistency, and must not
be silently shifted.

Dropped-connection bursts and per-program drops are often the only network
evidence in a disk-only case (beaconing, exfiltration attempts, lateral
scans that the event log no longer holds).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_LOG_BYTES = 64 * 1024 * 1024
_MAX_ROWS = 50_000

_TIME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})$")
_LOCAL_PRIVATE_RE = re.compile(r"^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")


def parse_fw_log(text: str, source_path: str) -> list[dict]:
    """Parse one firewall log following its declared field order."""
    fields: list[str] = []
    time_format = ""
    rows: list[dict] = []
    for line in text.splitlines():
        if len(line) > 4096:
            continue
        if line.startswith("#"):
            body = line.lstrip("#").strip()
            if body.startswith("Fields:"):
                fields = body[len("Fields:") :].strip().split()
            elif body.startswith("Time Format:"):
                time_format = body[len("Time Format:") :].strip()
            continue
        if not fields:
            continue
        parts = line.split()
        if len(parts) != len(fields):
            continue  # a torn last line after a crash is dropped, not guessed
        rec = dict(zip(fields, parts, strict=True))
        m = _TIME_RE.match(rec.get("time", ""))
        if not m:
            continue
        try:
            when = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        except ValueError:
            continue
        if len(rows) >= _MAX_ROWS:
            break
        action = (rec.get("action") or "").upper()
        direction = (rec.get("direction") or rec.get("dir") or "").upper() or None
        protocol = (rec.get("protocol") or "").upper() or None
        if direction is None:
            # older formats omit direction: infer from private-address side
            src = rec.get("src-ip", "")
            direction = "OUT" if _LOCAL_PRIVATE_RE.match(src) else "IN"
        local_ip = local_port = remote_ip = remote_port = None
        if direction == "OUT":
            local_ip, local_port = rec.get("src-ip"), rec.get("src-port")
            remote_ip, remote_port = rec.get("dst-ip"), rec.get("dst-port")
        else:
            local_ip, local_port = rec.get("dst-ip"), rec.get("dst-port")
            remote_ip, remote_port = rec.get("src-ip"), rec.get("src-port")
        note_bits = {
            k: v
            for k, v in rec.items()
            if k
            in ("size", "tcpflags", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode", "info")
            and v not in ("-", "")
        }

        def _port(v: str | None) -> int | None:
            try:
                return int(v) if v and v != "-" else None
            except ValueError:
                return None

        rows.append(
            {
                "source_path": source_path,
                "time": when,
                "action": action or None,
                "direction": direction,
                "protocol": protocol,
                "local_ip": None if local_ip == "-" else local_ip,
                "local_port": _port(local_port),
                "remote_ip": None if remote_ip == "-" else remote_ip,
                "remote_port": _port(remote_port),
                "program_path": rec.get("path") if rec.get("path") not in (None, "-") else None,
                "note": (
                    f"tz={time_format or 'unknown'} (zone not recorded; time as written); "
                    f"extras={note_bits}"
                ),
                "source_ref": f"fw:{source_path}:{m.group(1)}:{rec.get('src-ip')}",
            }
        )
    return rows


class DiskFwLog:
    """Parse firewall logs found in the file listing."""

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
                fname = path.rsplit("\\", 1)[-1]
                if fname not in (
                    "pfirewall.log",
                    "firewall.log",
                    "pfirewall-public.log",
                    "pfirewall-domain.log",
                    "pfirewall-private.log",
                ):
                    continue
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_LOG_BYTES)
                if not blob:
                    continue
                rows.extend(parse_fw_log(blob.decode("utf-8", "replace"), frow["path"]))
        finally:
            img.close()
        yield ExtractionResult(
            "fw_event",
            build_table(
                "fw_event",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.fwlog",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
