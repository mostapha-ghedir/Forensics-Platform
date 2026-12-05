"""Deep extractor: Windows event log (EVTX) records.

Provided artifacts: event_record. Requires file_record (ADR-0020 reuse).
The detail JSON carries the EventData name/value pairs (ADR-0036) so
logon-type-aware signals (lateral movement) and service installs read
structured fields, not free text.
"""

from __future__ import annotations

import json
import struct
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_EVTX_BYTES = 512 * 1024 * 1024


def _parse_time(text: str | None) -> datetime | None:
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


class DiskEvtx:
    """Parse .evtx files found in file_record rows into event records."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        try:
            from Evtx.Evtx import Evtx  # noqa: F401 - availability check
        except ImportError as exc:
            raise ExtractorSkipped("python-evtx not installed") from exc

        ek = request.evidence.cache_key
        max_files = int(request.params.get("max_files", 20))
        max_records = int(request.params.get("max_records", 10_000))
        out_dir = Path(request.out_dir) / "evtx"
        out_dir.mkdir(parents=True, exist_ok=True)
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            candidates = [
                r
                for r in files.to_pylist()
                if (r.get("extension") or "").lower() == "evtx"
                and not r.get("is_deleted")
                and not r.get("snapshot_id")
            ][:max_files]
            for i, frow in enumerate(candidates):
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_EVTX_BYTES)
                if blob is None or blob[:8] != b"ElfFile\x00":
                    continue
                tmp = out_dir / f"log{i}.evtx"
                tmp.write_bytes(blob)
                rows.extend(self._parse_file(tmp, frow["path"], max_records - len(rows)))
        finally:
            img.close()
        yield ExtractionResult(
            "event_record",
            build_table(
                "event_record",
                rows,
                evidence_key=ek,
                extractor_id="disk.evtx",
                extractor_version="0.3.0",
                run_id=request.run_id,
            ),
        )

    @staticmethod
    def _parse_file(tmp: Path, source_path: str, budget: int) -> list[dict]:
        from Evtx.Evtx import Evtx

        rows: list[dict] = []
        with Evtx(str(tmp)) as evtx:
            fh = evtx.get_file_header()
            for chunk in fh.chunks():
                try:
                    records = list(chunk.records())
                except Exception:
                    # a damaged chunk must not abort the log: fall back to a
                    # raw scan for record headers (0x2a2a magic + size) inside
                    # the chunk bytes and recover what still parses
                    records = []
                    try:
                        raw = bytes(chunk.data())
                    except Exception:
                        continue
                    pos = 0
                    while budget > 0:
                        pos = raw.find(b"\x2a\x2a\x00\x00", pos)
                        if pos < 0 or pos + 8 > len(raw):
                            break
                        size = struct.unpack_from("<I", raw, pos + 4)[0]
                        if size < 0x18 or pos + size > len(raw):
                            pos += 4
                            continue
                        blob = raw[pos : pos + size]
                        try:
                            recovered = _recover_orphan_record(blob, source_path)
                        except Exception:
                            recovered = None
                        if recovered:
                            rows.append(recovered)
                            budget -= 1
                        pos += size
                    continue
                for record in records:
                    if budget <= 0:
                        return rows
                    try:
                        xml_text = record.xml()
                    except Exception:
                        # the record header parsed but the XML did not: recover
                        # the ids directly from the binary record header
                        recovered = _recover_orphan_record(bytes(record.data()), source_path)
                        if recovered:
                            rows.append(recovered)
                            budget -= 1
                        continue
                    row = DiskEvtx._parse_xml(xml_text, record, source_path)
                    if row is not None:
                        rows.append(row)
                        budget -= 1
        return rows

    @staticmethod
    def _parse_xml(xml_text: str, record, source_path: str) -> dict | None:
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return None
        system = root.find("System")
        if system is None:
            return None

        def text(tag: str) -> str | None:
            el = system.find(tag)
            return el.text if el is not None and el.text else None

        def attr(tag: str, name: str) -> str | None:
            el = system.find(tag)
            return el.get(name) if el is not None else None

        try:
            record_id = int(text("EventRecordID") or 0)
            event_id = int(text("EventID") or 0)
        except ValueError:
            return None
        detail = {}
        exec_el = system.find("Execution")
        if exec_el is not None:
            detail["process_id"] = exec_el.get("ProcessID")
            detail["thread_id"] = exec_el.get("ThreadID")
        if text("Task"):
            detail["task"] = text("Task")
        corr = system.find("Correlation")
        if corr is not None and corr.get("ActivityID"):
            detail["activity_id"] = corr.get("ActivityID")
        # EventData payloads (ADR-0036): LogonType, TargetUserName, ImagePath...
        # are what the lateral-movement / service / account signals read.
        event_data = root.find("EventData")
        if event_data is not None:
            for data_el in event_data.findall("Data"):
                name = data_el.get("Name")
                if not name:
                    continue
                value = (data_el.text or "").strip()
                if value:
                    detail[f"event.{name}"] = value[:512]
        return {
            "channel": text("Channel"),
            "provider": attr("Provider", "Name"),
            "record_id": record_id,
            "event_id": event_id,
            "time": _parse_time(attr("TimeCreated", "SystemTime")),
            "computer": text("Computer"),
            "level": _safe_int(text("Level")),
            "detail": json.dumps(detail),
            "source_ref": f"evtx:{source_path}#{record_id}",
        }


def _safe_int(text: str | None) -> int | None:
    try:
        return int(text) if text is not None else None
    except ValueError:
        return None


def _recover_orphan_record(blob: bytes, source_path: str) -> dict | None:
    """Recover an orphaned EVTX record from its binary header: the 0x2a2a
    magic + size header carries the event id, timestamps and record id even
    when the XML no longer parses — partial evidence, honestly marked."""
    if len(blob) < 0x18 or blob[:4] != b"\x2a\x2a\x00\x00":
        return None
    size = struct.unpack_from("<I", blob, 4)[0]
    if size < 0x18 or size > len(blob):
        return None
    try:
        record_id = struct.unpack_from("<Q", blob, 8)[0]
        ft = struct.unpack_from("<Q", blob, 16)[0]
    except struct.error:
        return None
    when = None
    try:
        when = datetime.fromtimestamp(ft / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        when = None
    return {
        "channel": None,
        "provider": None,
        "record_id": record_id,
        "event_id": None,
        "time": when,
        "computer": None,
        "level": None,
        "detail": json.dumps({"recovered": "orphaned record header"}, separators=(",", ":")),
        "source_ref": f"evtx:orphan:{record_id}@{source_path}",
    }
